mod token_deposit;
#[cfg(feature = "checkpoint-continuity-v2")]
mod token_settlement_v2;

use {
    crate::{
        checkpoint::CheckpointArtifactV1,
        ephemeral_tpu::EphemeralTpu,
        ephemeral_tx_client::{EphemeralTransactionClient, EphemeralTransactionClientOptions},
        settlement::{
            ReceiptBalanceSettlement, TokenWithdrawalPayoutEvent, TokenWithdrawalSettlement,
            WithdrawalPayoutEvent,
        },
        slot_advancer::SlotAdvancer,
        unsettled_state::{
            RecoveredUnsettledState, RecoveryOutcome, UnsettledSessionIdentity, UnsettledStateStore,
        },
        EphemeralRollupSettings,
    },
    crossbeam_channel::{unbounded, Sender},
    log::{debug, info, warn},
    solana_account::{
        state_traits::StateMutWincode, AccountSharedData, ReadableAccount, WritableAccount,
    },
    solana_accounts_db::accounts_db::AccountsDb,
    solana_clock::Slot,
    solana_gossip::cluster_info::ClusterInfo,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_lattice_hash::lt_hash::{Checksum, LtHash},
    solana_leader_schedule::SlotLeader,
    solana_ledger::{blockstore::Blockstore, leader_schedule_cache::LeaderScheduleCache},
    solana_loader_v3_interface::state::UpgradeableLoaderState,
    solana_message::{v0::LoadedAddresses, Message, VersionedMessage},
    solana_program_pack::Pack,
    solana_pubkey::Pubkey,
    solana_rpc::{
        er_history::{ErHistoryStore, DEFAULT_MAX_RETAINED_SLOTS},
        max_slots::MaxSlots,
        northstar::NorthStarSyncStatus,
        optimistically_confirmed_bank_tracker::OptimisticallyConfirmedBank,
        rpc::{ErNodeInfo, JsonRpcConfig},
        rpc_pubsub_service::{PubSubConfig, PubSubService},
        rpc_service::JsonRpcService,
        rpc_subscriptions::RpcSubscriptions,
    },
    solana_runtime::{
        bank::{Bank, DropCallback},
        bank_forks::BankForks,
        commitment::{BlockCommitmentCache, CommitmentSlots},
    },
    solana_sdk_ids::bpf_loader_upgradeable,
    solana_send_transaction_service::send_transaction_service,
    solana_signer::Signer,
    solana_svm::account_loader::PROGRAM_OWNERS,
    solana_transaction::versioned::VersionedTransaction,
    solana_transaction_status::{TransactionStatusMeta, VersionedTransactionWithStatusMeta},
    spl_token_interface::state::Mint,
    std::{
        collections::{HashMap, HashSet},
        net::{IpAddr, Ipv4Addr, SocketAddr},
        path::PathBuf,
        sync::{
            atomic::{AtomicBool, AtomicU64, Ordering},
            Arc, Mutex, RwLock,
        },
        thread::{Builder, JoinHandle},
        time::Duration,
    },
    tempfile::TempDir,
    tokio::runtime::Runtime as TokioRuntime,
};

// A removed ER bank may still serve a frozen RPC snapshot. Reclaim its own
// unrooted cache only at last drop, without touching the shared L1 prune queue.
#[derive(Debug, Clone)]
struct ErBankDropCallback;

impl DropCallback for ErBankDropCallback {
    fn callback(&self, bank: &Bank) {
        bank.rc
            .accounts
            .accounts_db
            .purge_dropped_ephemeral_bank(bank.bank_id());
    }

    fn clone_box(&self) -> Box<dyn DropCallback + Send + Sync> {
        Box::new(self.clone())
    }
}

const MAX_WITHDRAWAL_PAYOUT_EVENTS: usize = 10_000;

#[cfg(test)]
const TEST_PORT_RANGE: core::ops::Range<u16> = 20_000..30_000;
#[cfg(test)]
static NEXT_TEST_PORT: AtomicU64 = AtomicU64::new(TEST_PORT_RANGE.start as u64);
#[cfg(test)]
static TEST_SOCKET_ADDRS: Mutex<Vec<SocketAddr>> = Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn find_free_test_addr() -> SocketAddr {
    loop {
        let candidate = NEXT_TEST_PORT.fetch_add(1, Ordering::Relaxed);
        let range_len = u64::from(TEST_PORT_RANGE.end - TEST_PORT_RANGE.start);
        let port = TEST_PORT_RANGE.start + (candidate % range_len) as u16;
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let Ok(udp) = solana_net_utils::sockets::bind_to(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        else {
            continue;
        };
        let Ok(tcp) = std::net::TcpListener::bind(addr) else {
            continue;
        };

        // Keep test allocations outside Linux's default ephemeral client-port range. Dropping
        // these probes before runtime startup is then safe from concurrent outbound connections.
        drop((udp, tcp));
        let mut allocated = TEST_SOCKET_ADDRS.lock().unwrap();
        if allocated.contains(&addr) {
            continue;
        }
        allocated.push(addr);
        return addr;
    }
}

#[cfg(test)]
#[allow(clippy::type_complexity)]
static REANCHOR_AFTER_BANK_FORKS_REPLACE_HOOK: Mutex<Option<(Pubkey, Box<dyn FnMut() + Send>)>> =
    Mutex::new(None);
#[cfg(test)]
#[allow(clippy::type_complexity)]
static RESET_AFTER_BANK_FORKS_REPLACE_HOOK: Mutex<Option<(Pubkey, Box<dyn FnMut() + Send>)>> =
    Mutex::new(None);

#[derive(Debug, Clone, Copy)]
struct PendingUndelegation {
    request_pda: Pubkey,
    frozen_at: Slot,
    approved: bool,
}

/// One account whose ER state hash differs from the current L1 anchor state hash.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ErStateDiffAccount {
    pub pubkey: Pubkey,
    pub l1_account: Option<AccountSharedData>,
    pub er_account: AccountSharedData,
    pub l1_lt_hash: LtHash,
    pub er_lt_hash: LtHash,
}

/// Lattice-hash accumulator for all account changes that exist in ER but not L1.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ErStateDiff {
    pub accounts: Vec<ErStateDiffAccount>,
    pub lt_hash: LtHash,
}

impl ErStateDiff {
    pub fn checksum(&self) -> Checksum {
        self.lt_hash.checksum()
    }
}

#[cfg(feature = "checkpoint-continuity-v2")]
pub(crate) struct SealedSettlementInputs {
    pub(crate) er_slot: Slot,
    pub(crate) diff: ErStateDiff,
    pub(crate) delegated: HashSet<Pubkey>,
    pub(crate) receipts: Vec<ReceiptBalanceSettlement>,
}

pub struct EphemeralRuntime {
    bank_forks: Arc<RwLock<BankForks>>,
    /// Serializes ER bank mutations with slot advancement and tx execution.
    bank_operation_lock: Arc<Mutex<()>>,
    block_commitment_cache: Arc<RwLock<BlockCommitmentCache>>,
    optimistically_confirmed_bank: Arc<RwLock<OptimisticallyConfirmedBank>>,
    rpc_service: Option<JsonRpcService>,
    rpc_addr: SocketAddr,
    /// Sonic: PubSub WebSocket service for subscriptions.
    pubsub_service: Option<PubSubService>,
    /// Sonic: Trigger to cancel PubSub service on shutdown.
    pubsub_trigger: Option<stream_cancel::Trigger>,
    /// Sonic: RPC subscriptions shared between PubSub and slot advancer.
    rpc_subscriptions: Arc<RpcSubscriptions>,
    ws_addr: SocketAddr,
    /// Sonic: TPU QUIC endpoint for direct transaction submission.
    tpu: Option<EphemeralTpu>,
    tpu_addr: SocketAddr,
    /// Sonic: Controls the RPC service lifetime — only set on final shutdown.
    rpc_exit: Arc<AtomicBool>,
    /// Sonic: Controls the current SlotAdvancer — set when resetting to new parent.
    advancer_exit: Arc<AtomicBool>,
    slot_advancer: Option<SlotAdvancer>,
    /// Snapshot of delegated account state at ER creation time.
    /// Used for settlement diff computation (future task).
    initial_account_snapshots: HashMap<Pubkey, AccountSharedData>,
    /// Set of delegated account pubkeys for fast lookup.
    /// Shared with EphemeralTransactionClient — wrapped in RwLock so new
    /// delegations arriving from L1 can be added at runtime.
    delegated_accounts: Arc<RwLock<HashSet<Pubkey>>>,
    frozen_accounts: Arc<RwLock<HashSet<Pubkey>>>,
    undelegation_requests: Arc<RwLock<HashMap<Pubkey, PendingUndelegation>>>,
    /// Shared with EphemeralTransactionClient - tracks accounts that have been written to on this ER.
    touched_accounts: Arc<RwLock<HashSet<Pubkey>>>,
    /// Sonic: Thin in-memory source of truth for ER-local account writes across
    /// L1 reanchors. Rehydrated into the current Bank so existing SVM/RPC code
    /// paths can keep using normal Bank account access.
    er_account_overlay: Arc<RwLock<HashMap<Pubkey, AccountSharedData>>>,
    /// Sonic: Hold current L1 anchor bank alive even if ER banks sever parent
    /// links. Without this, dropping the ER root would drop the unrooted L1
    /// parent bank and purge its slot from the shared AccountsDb.
    l1_anchor_bank: Arc<Bank>,
    /// Sonic: Old ER fork trees are dropped on a dedicated reaper thread so a
    /// session reset does not synchronously destroy thousands of banks on the
    /// `solNorthStar` service thread.
    retired_bank_forks_sender: Option<Sender<BankForks>>,
    retired_bank_forks_reaper: Option<JoinHandle<()>>,
    retired_bank_forks_pending: Arc<AtomicU64>,
    #[cfg(test)]
    retired_bank_forks_reaper_pause: Arc<AtomicBool>,

    /// Sonic: When false, the tx_client rejects all transactions.
    /// Set to true when an ephemeral session is active.
    active: Arc<AtomicBool>,
    /// Sonic: Current session PDA, shared with the RPC handler.
    session_pda: Arc<RwLock<Option<Pubkey>>>,
    /// Sonic: L1 sync cursor, shared with the RPC handler.
    sync_status: Arc<NorthStarSyncStatus>,
    /// Sonic: In-memory ER transaction history for Phase 1 history APIs.
    er_history_store: Arc<ErHistoryStore>,
    /// Successful ER SOL withdrawal transfers paired with payout recipient memos.
    withdrawal_payout_events: Arc<RwLock<Vec<WithdrawalPayoutEvent>>>,
    unsettled_state_store: Arc<UnsettledStateStore>,
    token_withdrawal_payout_events: Arc<RwLock<Vec<TokenWithdrawalPayoutEvent>>>,
    portal_program_id: Pubkey,

    _tx_client: EphemeralTransactionClient,
    manager_keypair: Arc<Keypair>,
    settings: EphemeralRollupSettings,
    slot_duration: Duration,
    _ledger_dir: TempDir,
    _runtime: Arc<TokioRuntime>,
}

impl EphemeralRuntime {
    fn delegation_record_pda(
        portal_program_id: &Pubkey,
        delegated_account: &Pubkey,
    ) -> (Pubkey, u8) {
        let (pda, bump) =
            northstar_portal::find_delegation_record_pda(portal_program_id, delegated_account);
        (pda, bump)
    }

    fn effective_delegated_account(
        parent_bank: &Bank,
        portal_program_id: &Pubkey,
        grid_id: u64,
        delegated_account: &Pubkey,
        account: &AccountSharedData,
    ) -> Option<AccountSharedData> {
        if account.owner() != portal_program_id {
            warn!(
                "Account {} listed as delegated but owned by {}, not portal program {}. Skipping.",
                delegated_account,
                account.owner(),
                portal_program_id,
            );
            return None;
        }

        let (record_pubkey, _) = Self::delegation_record_pda(portal_program_id, delegated_account);
        let Some(record_account) = parent_bank.get_account(&record_pubkey) else {
            warn!(
                "Delegated account {delegated_account} missing delegation record {record_pubkey}"
            );
            return None;
        };
        let Some(crate::portal_state::PortalAccount::DelegationRecord(record)) =
            crate::portal_state::try_parse_raw_portal_account(record_account.data())
        else {
            warn!("Delegation record {record_pubkey} has invalid account data");
            return None;
        };

        if record.grid_id != grid_id {
            warn!(
                "Delegation record {} grid {} does not match active grid {}",
                record_pubkey, record.grid_id, grid_id,
            );
            return None;
        }

        let owner_program = record.owner_program;
        let mut effective_account = account.clone();
        effective_account.set_owner(owner_program);
        Some(effective_account)
    }

    /// Slot offset that separates ER slot numbers from L1 slot numbers.
    /// The ER and L1 share the same `AccountsDb`, whose root tracker requires
    /// `add_root` calls in monotonically increasing order.  By placing ER slots
    /// far above any reachable L1 slot we guarantee the two never interleave.
    ///
    /// We use 1 trillion which is unreachable by L1 in practice
    /// (at 2.5 slots/sec it would take ~14,000 years) but small enough to avoid
    /// arithmetic overflows in tick-height calculations.
    /// Compute the ER slot used when spinning up an ephemeral fork.
    ///
    /// The ER and L1 share the same `AccountsDb`. If an ER slot ever coincides
    /// with a slot the L1 later reaches, the L1's `AccountsBackgroundService`
    /// will panic in `purge_slot_cache_pubkeys` (the shared `AccountsStorage`
    /// already has an entry for that slot, produced by the ER).
    ///
    /// We therefore place the ER at `parent.slot + ER_SLOT_OFFSET`, where the
    /// offset is large enough that L1 can never catch up in any realistic
    /// timeframe (2^40 slots ≈ 1.4e13 years at 2.5 slots/s) while still being
    /// far below `Slot::MAX` so tick-height / block-height arithmetic never
    /// overflows.
    ///
    /// Epoch safety is handled separately: ER banks are constructed with
    /// `Bank::new_from_parent_ephemeral`, which suppresses all epoch-boundary
    /// side effects (stake-history rebuild, `begin_partitioned_rewards`,
    /// `update_epoch_stakes`, `distribute_partitioned_epoch_rewards`). That
    /// makes it safe for the ER slot to land in an arbitrarily distant epoch.
    fn er_slot_for(parent: &Bank) -> u64 {
        const ER_SLOT_OFFSET: u64 = 1u64 << 40;
        parent.slot().saturating_add(ER_SLOT_OFFSET)
    }

    fn advertise_addr(addr: SocketAddr) -> SocketAddr {
        if addr.ip().is_unspecified() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
        } else {
            addr
        }
    }

    fn spawn_bank_forks_reaper(
        pending: Arc<AtomicU64>,
        #[cfg(test)] pause: Arc<AtomicBool>,
    ) -> (Sender<BankForks>, JoinHandle<()>) {
        let (sender, receiver) = unbounded::<BankForks>();
        let thread_hdl = Builder::new()
            .name("solNorthStarReaper".to_string())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                while let Ok(retired_bank_forks) = receiver.recv() {
                    #[cfg(test)]
                    while pause.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(10));
                    }

                    drop(retired_bank_forks);
                    pending.fetch_sub(1, Ordering::Relaxed);
                }
            })
            .unwrap();
        (sender, thread_hdl)
    }

    fn retire_bank_forks(&self, old_bank_forks: BankForks) {
        if let Some(sender) = &self.retired_bank_forks_sender {
            self.retired_bank_forks_pending
                .fetch_add(1, Ordering::Relaxed);
            if let Err(err) = sender.send(old_bank_forks) {
                drop(err.0);
                self.retired_bank_forks_pending
                    .fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    #[cfg(test)]
    fn set_bank_forks_reaper_paused(&self, paused: bool) {
        self.retired_bank_forks_reaper_pause
            .store(paused, Ordering::Relaxed);
    }

    #[cfg(test)]
    fn retired_bank_forks_pending(&self) -> u64 {
        self.retired_bank_forks_pending.load(Ordering::Relaxed)
    }

    fn prepare_initial_working_bank(bank: &Bank) {
        let ticks_per_slot = bank.ticks_per_slot();
        bank.set_tick_height(bank.max_tick_height() - ticks_per_slot);
    }

    fn freeze_and_rotate_bank_for_rpc(
        bank_forks: &Arc<RwLock<BankForks>>,
        block_commitment_cache: &Arc<RwLock<BlockCommitmentCache>>,
        optimistically_confirmed_bank: &Arc<RwLock<OptimisticallyConfirmedBank>>,
        rpc_subscriptions: Option<&Arc<RpcSubscriptions>>,
        er_history_store: &Arc<ErHistoryStore>,
        er_fee_structure: &solana_fee_structure::FeeStructure,
        recent_blockhash_max_age: usize,
    ) -> Arc<Bank> {
        let (frozen_slot, frozen_bank, next_bank_slot, next_bank_arc) = {
            let current_bank = bank_forks.read().unwrap().working_bank();
            current_bank.freeze();
            er_history_store.finalize_slot(&current_bank);

            let frozen_slot = current_bank.slot();
            let frozen_bank = current_bank.clone();
            let next_bank_slot = frozen_slot.saturating_add(1);
            let mut next_bank = Bank::new_from_parent_ephemeral(
                current_bank,
                SlotLeader::default(),
                next_bank_slot,
            );
            next_bank.configure_er(er_fee_structure, recent_blockhash_max_age);
            // This frozen root is pruned after the child advances, so materialize its
            // slot-local overlay in the child before handing it to SlotAdvancer.
            SlotAdvancer::carry_forward_modified_accounts(&frozen_bank, &next_bank);
            let next_bank_arc = {
                let mut bank_forks_write = bank_forks.write().unwrap();
                let inserted = bank_forks_write.insert(next_bank);
                inserted.clone_without_scheduler()
            };

            // Sonic: ER account lookup uses `ancestors`, not recursive parent
            // traversal. Once child exists, older ER banks no longer need to
            // keep their own parent links alive. Clear only ER->ER links; do
            // not mutate the L1 anchor bank.
            if let Some(parent) = frozen_bank.parent() {
                if parent.slot() >= (1u64 << 40) {
                    parent.disconnect_from_parent();
                }
            }

            (frozen_slot, frozen_bank, next_bank_slot, next_bank_arc)
        };

        *block_commitment_cache.write().unwrap() = BlockCommitmentCache::new(
            std::collections::HashMap::new(),
            0,
            CommitmentSlots {
                slot: frozen_slot,
                root: frozen_slot,
                highest_confirmed_slot: frozen_slot,
                highest_super_majority_root: frozen_slot,
            },
        );
        *optimistically_confirmed_bank.write().unwrap() =
            OptimisticallyConfirmedBank { bank: frozen_bank };
        er_history_store.notify_confirmed_slot_published(frozen_slot);

        if let Some(subs) = rpc_subscriptions {
            subs.notify_slot(next_bank_slot, frozen_slot, next_bank_slot);
            subs.notify_roots(vec![next_bank_slot]);
        }

        next_bank_arc
    }

    pub fn new(
        parent_bank: Arc<Bank>,
        cluster_info: Arc<ClusterInfo>,
        settings: EphemeralRollupSettings,
        rpc_addr: SocketAddr,
        ws_addr: SocketAddr,
        tpu_addr: SocketAddr,
        portal_program_id: Pubkey,
        manager_keypair: Arc<Keypair>,
    ) -> Result<Self, String> {
        Self::new_with_slot_duration(
            parent_bank,
            cluster_info,
            settings,
            rpc_addr,
            ws_addr,
            tpu_addr,
            portal_program_id,
            manager_keypair,
            crate::DEFAULT_ER_SLOT_DURATION,
            DEFAULT_MAX_RETAINED_SLOTS,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_slot_duration(
        parent_bank: Arc<Bank>,
        cluster_info: Arc<ClusterInfo>,
        settings: EphemeralRollupSettings,
        rpc_addr: SocketAddr,
        ws_addr: SocketAddr,
        tpu_addr: SocketAddr,
        portal_program_id: Pubkey,
        manager_keypair: Arc<Keypair>,
        slot_duration: Duration,
        er_history_max_retained_slots: usize,
    ) -> Result<Self, String> {
        // Place ER slots far above L1 slots so the shared AccountsDb root
        // tracker never sees an out-of-order add_root from either side.
        let ephemeral_slot = Self::er_slot_for(&parent_bank);
        info!(
            "EphemeralRuntime::new: parent_slot={}, ephemeral_slot={}, parent_epoch={}, \
             slots_per_epoch={}",
            parent_bank.slot(),
            ephemeral_slot,
            parent_bank.epoch(),
            parent_bank.get_slots_in_epoch(parent_bank.epoch()),
        );
        let transaction_max_age = crate::er_transaction_max_age_for_slot_duration(slot_duration);
        let recent_blockhash_max_age =
            crate::er_recent_blockhash_max_age_for_slot_duration(slot_duration);
        let mut bank = Bank::new_from_parent_ephemeral_isolated(
            parent_bank.clone(),
            SlotLeader::default(),
            ephemeral_slot,
        );
        bank.configure_er(&settings.er_fee_structure, recent_blockhash_max_age);
        bank.set_callback(Some(Box::new(ErBankDropCallback)));
        info!(
            "EphemeralRuntime::new: ER fees configured at {} lamports/signature",
            settings.er_fee_structure.lamports_per_signature
        );
        info!(
            "EphemeralRuntime::new: ER bank created, slot={}, epoch={}",
            bank.slot(),
            bank.epoch(),
        );

        // The bank inherits tick_height from the L1 parent, but max_tick_height
        // is (ephemeral_slot + 1) * ticks_per_slot.  When the ER slot is in the
        // same epoch (not offset by 1 trillion), the gap is smaller, but we
        // still warp tick_height so only one slot's worth of ticks remains.
        Self::prepare_initial_working_bank(&bank);

        let bank_forks = BankForks::new_rw_arc_ephemeral(bank);
        let initial_bank = Arc::clone(&bank_forks.read().unwrap().root_bank());

        // Validate and snapshot delegated accounts
        let mut initial_account_snapshots = HashMap::new();
        let mut delegated_accounts = HashSet::new();

        for pubkey in &settings.delegated_accounts {
            let Some(account) = parent_bank.get_account(pubkey) else {
                warn!("Account {pubkey} listed as delegated but does not exist on L1. Skipping.");
                continue;
            };
            let Some(effective_account) = Self::effective_delegated_account(
                &parent_bank,
                &portal_program_id,
                settings.grid_id,
                pubkey,
                &account,
            ) else {
                continue;
            };
            info!("Delegated account {} validated and snapshotted", pubkey);
            initial_account_snapshots.insert(*pubkey, account);
            initial_bank.store_account(pubkey, &effective_account);
            delegated_accounts.insert(*pubkey);
        }

        info!(
            "EphemeralRuntime: {} of {} delegated accounts validated",
            delegated_accounts.len(),
            settings.delegated_accounts.len(),
        );

        let delegated_set = Arc::new(RwLock::new(delegated_accounts.clone()));
        let frozen_accounts = Arc::new(RwLock::new(HashSet::new()));
        let undelegation_requests = Arc::new(RwLock::new(HashMap::new()));
        let touched_accounts = Arc::new(RwLock::new(HashSet::new()));
        let er_account_overlay = Arc::new(RwLock::new(
            initial_account_snapshots
                .iter()
                .filter_map(|(pubkey, account)| {
                    Self::effective_delegated_account(
                        &parent_bank,
                        &portal_program_id,
                        settings.grid_id,
                        pubkey,
                        account,
                    )
                    .map(|effective| (*pubkey, effective))
                })
                .collect::<HashMap<_, _>>(),
        ));
        if let Some(account) = initial_bank.get_account(&manager_keypair.pubkey()) {
            er_account_overlay
                .write()
                .unwrap()
                .insert(manager_keypair.pubkey(), account);
        }
        let bank_operation_lock = Arc::new(Mutex::new(()));
        // Sonic: Starts inactive — transactions rejected until activate() is called
        let active = Arc::new(AtomicBool::new(false));
        let session_pda: Arc<RwLock<Option<Pubkey>>> = Arc::new(RwLock::new(None));
        let sync_status = Arc::new(NorthStarSyncStatus::new(parent_bank.slot()));
        let er_history_store = Arc::new(ErHistoryStore::new(er_history_max_retained_slots));
        let withdrawal_payout_events = Arc::new(RwLock::new(Vec::new()));
        let unsettled_state_store = Arc::new(UnsettledStateStore::default());
        let token_withdrawal_payout_events = Arc::new(RwLock::new(Vec::new()));

        let ledger_dir = TempDir::new().map_err(|e| e.to_string())?;
        let blockstore = Arc::new(Blockstore::open(ledger_dir.path()).map_err(|e| e.to_string())?);

        let slot = initial_bank.slot();
        let block_commitment_cache = Arc::new(RwLock::new(BlockCommitmentCache::new(
            std::collections::HashMap::new(),
            0,
            CommitmentSlots {
                slot,
                root: slot,
                highest_confirmed_slot: slot,
                highest_super_majority_root: slot,
            },
        )));
        let tx_client = EphemeralTransactionClient::new_with_options(
            bank_forks.clone(),
            bank_operation_lock.clone(),
            delegated_set.clone(),
            touched_accounts.clone(),
            active.clone(),
            EphemeralTransactionClientOptions::new(
                er_account_overlay.clone(),
                er_history_store.clone(),
                block_commitment_cache.clone(),
            )
            .with_l1_delegation_bank(parent_bank.clone(), settings.grid_id)
            .with_transaction_max_age(transaction_max_age)
            .with_frozen_accounts(frozen_accounts.clone())
            .with_withdrawal_payout_events(
                portal_program_id,
                session_pda.clone(),
                withdrawal_payout_events.clone(),
                token_withdrawal_payout_events.clone(),
            )
            .with_unsettled_state_store(unsettled_state_store.clone())
            .with_sync_status(sync_status.clone()),
        );

        let optimistically_confirmed_bank = Arc::new(RwLock::new(OptimisticallyConfirmedBank {
            bank: Arc::clone(&initial_bank),
        }));

        let initial_bank = Self::freeze_and_rotate_bank_for_rpc(
            &bank_forks,
            &block_commitment_cache,
            &optimistically_confirmed_bank,
            None,
            &er_history_store,
            &settings.er_fee_structure,
            recent_blockhash_max_age,
        );

        let leader_schedule_cache = Arc::new(LeaderScheduleCache::default());

        let max_slots = Arc::new(MaxSlots::default());

        let max_complete_transaction_status_slot = Arc::new(AtomicU64::default());

        let genesis_hash = initial_bank.hash();

        let validator_exit = Arc::new(RwLock::new(solana_validator_exit::Exit::default()));
        // Sonic: Separate exit flags for RPC service and slot advancer.
        // rpc_exit controls the RPC service lifetime (set only on final shutdown).
        // advancer_exit controls the current SlotAdvancer (set when resetting to new parent).
        let rpc_exit = Arc::new(AtomicBool::new(false));
        let advancer_exit = Arc::new(AtomicBool::new(false));
        let override_health_check = Arc::new(AtomicBool::new(true));

        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(16)
                .max_blocking_threads(16)
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?,
        );

        let rpc_config = JsonRpcConfig {
            full_api: true,
            enable_rpc_transaction_history: false,
            disable_health_check: true,
            rpc_threads: 16,
            rpc_blocking_threads: 16,
            ..JsonRpcConfig::default()
        };

        let advertised_rpc_addr = Self::advertise_addr(rpc_addr);
        let advertised_ws_addr = Self::advertise_addr(ws_addr);
        let advertised_tpu_addr = Self::advertise_addr(tpu_addr);

        let rpc_service = JsonRpcService::new_with_client(
            rpc_addr,
            rpc_config,
            None,
            bank_forks.clone(),
            block_commitment_cache.clone(),
            blockstore.clone(),
            cluster_info.clone(),
            genesis_hash,
            ledger_dir.path(),
            validator_exit,
            rpc_exit.clone(),
            override_health_check,
            optimistically_confirmed_bank.clone(),
            send_transaction_service::Config::default(),
            max_slots,
            leader_schedule_cache,
            tx_client.clone(),
            max_complete_transaction_status_slot.clone(),
            None,
            runtime.clone(),
            Some(delegated_set.clone()),
            Some(session_pda.clone()),
            Some(er_history_store.clone()),
            Some(ErNodeInfo {
                identity: manager_keypair.pubkey(),
                rpc: advertised_rpc_addr,
                pubsub: advertised_ws_addr,
                tpu_quic: advertised_tpu_addr,
                er_root_slot: ephemeral_slot,
                slot_duration_ms: u64::try_from(slot_duration.as_millis()).unwrap_or(u64::MAX),
            }),
            Some(sync_status.clone()),
            Some(Arc::new(tx_client.clone()) as Arc<dyn solana_rpc::rpc::ErTxExecutor>),
        )?;

        // Sonic: Start PubSub WebSocket service. ER block subscriptions are
        // backed by ErHistoryStore, so enable blockSubscribe on this local path.
        let pubsub_config = PubSubConfig {
            enable_block_subscription: true,
            ..PubSubConfig::default_for_tests()
        };
        let rpc_subscriptions = Arc::new(RpcSubscriptions::new_with_config_and_er_history(
            rpc_exit.clone(),
            max_complete_transaction_status_slot,
            blockstore,
            bank_forks.clone(),
            block_commitment_cache.clone(),
            optimistically_confirmed_bank.clone(),
            &pubsub_config,
            None,
            Some(er_history_store.clone()),
        ));

        tx_client.set_rpc_subscriptions(rpc_subscriptions.clone());

        let (pubsub_service, pubsub_trigger) = {
            let (trigger, pubsub_svc) =
                PubSubService::new(pubsub_config, &rpc_subscriptions, ws_addr);
            (Some(pubsub_svc), Some(trigger))
        };

        info!("EphemeralRuntime PubSub listening at {ws_addr}");

        // Sonic: Start TPU QUIC endpoint
        let tpu_socket = solana_net_utils::sockets::bind_to(tpu_addr.ip(), tpu_addr.port())
            .map_err(|e| format!("Failed to bind ER TPU socket on {tpu_addr}: {e}"))?;
        let actual_tpu_addr = tpu_socket
            .local_addr()
            .map_err(|e| format!("Failed to get ER TPU local addr: {e}"))?;
        let tpu = EphemeralTpu::new(
            tpu_socket,
            &manager_keypair,
            tx_client.clone(),
            rpc_exit.clone(),
        )
        .map_err(|e| format!("Failed to start ER TPU: {e}"))?;

        info!("EphemeralRuntime TPU listening at {actual_tpu_addr}");

        info!(
            "EphemeralRuntime listening at {rpc_addr} with working slot {}",
            initial_bank.slot()
        );

        // Slot advancer is NOT started here — it will be started
        // when activate() is called (session opened).
        let retired_bank_forks_pending = Arc::new(AtomicU64::new(0));
        #[cfg(test)]
        let retired_bank_forks_reaper_pause = Arc::new(AtomicBool::new(false));
        let (retired_bank_forks_sender, retired_bank_forks_reaper) = Self::spawn_bank_forks_reaper(
            retired_bank_forks_pending.clone(),
            #[cfg(test)]
            retired_bank_forks_reaper_pause.clone(),
        );

        Ok(Self {
            bank_forks,
            bank_operation_lock,
            block_commitment_cache,
            optimistically_confirmed_bank,
            rpc_service: Some(rpc_service),
            rpc_addr,
            pubsub_service,
            pubsub_trigger,
            rpc_subscriptions,
            ws_addr,
            tpu: Some(tpu),
            tpu_addr: actual_tpu_addr,
            rpc_exit,
            advancer_exit,
            slot_advancer: None,
            initial_account_snapshots,
            delegated_accounts: delegated_set,
            frozen_accounts,
            undelegation_requests,
            touched_accounts,
            er_account_overlay,
            l1_anchor_bank: parent_bank,
            retired_bank_forks_sender: Some(retired_bank_forks_sender),
            retired_bank_forks_reaper: Some(retired_bank_forks_reaper),
            retired_bank_forks_pending,
            #[cfg(test)]
            retired_bank_forks_reaper_pause,
            active,
            session_pda,
            sync_status,
            er_history_store,
            withdrawal_payout_events,
            unsettled_state_store,
            token_withdrawal_payout_events,
            portal_program_id,

            settings,
            slot_duration,
            _tx_client: tx_client,
            manager_keypair,
            _ledger_dir: ledger_dir,
            _runtime: runtime,
        })
    }

    #[cfg(feature = "vrf-candidate-capture")]
    pub fn set_vrf_candidate_capture(
        &self,
        sink: Arc<crate::vrf_candidate_capture::CandidateCaptureSink>,
    ) {
        let _guard = self.bank_operation_lock.lock().unwrap();
        self._tx_client.set_candidate_capture(sink);
    }

    pub fn rpc_addr(&self) -> String {
        format!("http://{}", self.rpc_addr)
    }

    /// Sonic: Get the WebSocket address.
    pub fn ws_addr(&self) -> String {
        format!("ws://{}", self.ws_addr)
    }

    /// Sonic: Get the TPU QUIC address.
    pub fn tpu_addr(&self) -> SocketAddr {
        self.tpu_addr
    }

    /// Sonic: Activate the ephemeral rollup — starts slot advancer
    /// and begins accepting transactions.
    pub fn activate(&mut self) {
        info!("Activating ephemeral rollup at {}", self.rpc_addr);
        self.active.store(true, Ordering::Relaxed);

        // Start slot advancer if not already running
        if self.slot_advancer.is_none() {
            let advancer_exit = Arc::new(AtomicBool::new(false));
            self.advancer_exit = advancer_exit.clone();
            let initial_bank = self.bank_forks.read().unwrap().working_bank();
            self.slot_advancer = Some(crate::slot_advancer::SlotAdvancer::new_with_history(
                self.bank_forks.clone(),
                self.bank_operation_lock.clone(),
                self.block_commitment_cache.clone(),
                self.optimistically_confirmed_bank.clone(),
                initial_bank,
                crate::slot_advancer::Config {
                    slot_duration: self.slot_duration,
                    manager_account: Pubkey::default(),
                    er_fee_structure: self.settings.er_fee_structure.clone(),
                },
                advancer_exit,
                Some(self.rpc_subscriptions.clone()),
                Some(self.er_history_store.clone()),
            ));
        }
    }

    /// Sonic: Deactivate the ephemeral rollup — stops slot advancer
    /// and rejects transactions.
    pub fn deactivate(&mut self) {
        info!("Deactivating ephemeral rollup at {}", self.rpc_addr);
        self.active.store(false, Ordering::Relaxed);

        // Stop slot advancer
        self.advancer_exit.store(true, Ordering::Relaxed);
        if let Some(advancer) = self.slot_advancer.take() {
            advancer.join();
        }

        // Clear session PDA
        *self.session_pda.write().unwrap() = None;
        self._tx_client.clear_processed_signatures();
    }

    /// Sonic: Check if the ephemeral rollup is accepting transactions.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    /// Sonic: Set the current session PDA.
    pub fn set_session_pda(&mut self, pda: Pubkey) {
        let mut session_pda = self.session_pda.write().unwrap();
        if *session_pda != Some(pda) {
            self.withdrawal_payout_events.write().unwrap().clear();
            self.token_withdrawal_payout_events.write().unwrap().clear();
            self._tx_client.clear_processed_signatures();
        }
        *session_pda = Some(pda);
        self.settings.session_pda = pda;
    }

    /// Sonic: Apply settings from the active L1 session before resetting ER state.
    pub fn set_session_settings(&mut self, grid_id: u64, ttl_slots: u64, fee_cap: u64) {
        self.settings.grid_id = grid_id;
        self.settings.ttl_slots = ttl_slots;
        self.settings.fee_cap = fee_cap;
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    pub(crate) fn lineage_store_v2(
        &self,
    ) -> Option<crate::ephemeral_tx_client::SharedLineageStoreV2> {
        self._tx_client.lineage_store_v2()
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    pub fn configure_checkpoint_v2(
        &mut self,
        directory: &std::path::Path,
        identity: northstar_zk_types::continuity::SessionIdentityV2,
        mode: crate::lineage_store_v2::StartupModeV2,
    ) -> std::io::Result<()> {
        use crate::{
            continuity_v2::{AccountOriginV2, SettlementEffectV2, TransitionPayloadV2},
            WITHDRAWAL_SINK,
        };
        if self.is_active()
            || self._tx_client.lineage_store_v2().is_some()
            || identity.portal != self.portal_program_id.to_bytes()
            || identity.session != self.settings.session_pda.to_bytes()
            || identity.grid_id != self.settings.grid_id
            || identity.validator != self.manager_keypair.pubkey().to_bytes()
            || self.settings.er_fee_structure.lamports_per_signature != 0
            || self.settings.er_fee_structure.lamports_per_write_lock != 0
            || self
                .settings
                .er_fee_structure
                .compute_fee_bins
                .iter()
                .any(|bin| bin.fee != 0)
        {
            return Err(std::io::Error::other(
                "v2 lineage requires an inactive, identity-bound zero-fee runtime",
            ));
        }
        let session_account = self
            .l1_anchor_bank
            .get_account(&self.settings.session_pda)
            .ok_or_else(|| std::io::Error::other("v2 L1 session is missing"))?;
        let frame: northstar_portal::SessionV2 = borsh::from_slice(session_account.data())?;
        if session_account.owner() != &self.portal_program_id
            || !frame.is_valid()
            || frame.identity(&self.portal_program_id, &self.settings.session_pda) != identity
        {
            return Err(std::io::Error::other("v2 L1 session identity differs"));
        }
        let onchain_head = crate::lineage_l1_v2::checkpoint_head_from_l1_v2(
            &self.l1_anchor_bank,
            &self.portal_program_id,
            &self.settings.session_pda,
            &frame,
        )?
        .map(|(head, _)| head);
        let store = crate::lineage_store_v2::CheckpointLineageStoreV2::open(
            directory,
            identity,
            onchain_head,
            mode,
        )?;
        let state = store.working_state()?;
        let slot_floor = store
            .unsealed()
            .iter()
            .map(|transition| transition.er_slot)
            .chain(store.sealed().map(|sealed| sealed.er_slot))
            .chain(store.accepted_head().map(|head| head.er_slot))
            .max()
            .unwrap_or(0);
        if self.bank().slot() <= slot_floor {
            if self
                .er_account_overlay
                .read()
                .unwrap()
                .keys()
                .any(|key| *key != self.manager_keypair.pubkey() && *key != WITHDRAWAL_SINK)
            {
                return Err(std::io::Error::other(
                    "retained ER accounts require isolated lineage recovery",
                ));
            }
            self.reset_to_new_parent_with_slot_floor(self.l1_anchor_bank.clone(), slot_floor);
        }
        let mut recovered_signatures = Vec::new();
        for (slot, wire) in store.processed_transactions() {
            let transaction: VersionedTransaction =
                bincode::deserialize(wire).map_err(std::io::Error::other)?;
            let signature =
                transaction.signatures.first().copied().ok_or_else(|| {
                    std::io::Error::other("retained transaction has no signature")
                })?;
            recovered_signatures.push((signature, slot));
        }
        let mut sol_payouts = Vec::new();
        let mut token_payouts = Vec::new();
        for transition in store.pending_transitions() {
            let transaction = match &transition.payload {
                TransitionPayloadV2::Execution { transaction, .. }
                | TransitionPayloadV2::TokenIngress { transaction, .. } => transaction,
                TransitionPayloadV2::Ingress { .. } => continue,
            };
            let transaction: VersionedTransaction =
                bincode::deserialize(transaction).map_err(std::io::Error::other)?;
            let signature =
                transaction.signatures.first().copied().ok_or_else(|| {
                    std::io::Error::other("retained transaction has no signature")
                })?;
            for encoded in &transition.settlement_effects {
                match borsh::from_slice::<SettlementEffectV2>(encoded)? {
                    SettlementEffectV2::SolWithdrawal {
                        source,
                        recipient,
                        amount,
                        cumulative_withdrawn,
                    } => {
                        sol_payouts.push(WithdrawalPayoutEvent {
                            er_source: Pubkey::new_from_array(source),
                            l1_recipient: Pubkey::new_from_array(recipient),
                            lamports: amount,
                            cumulative_withdrawn,
                            signature,
                            er_slot: transition.er_slot,
                        });
                    }
                    SettlementEffectV2::TokenWithdrawal {
                        bridge,
                        session_bridge,
                        account,
                        destination,
                        amount,
                        decimals,
                        ..
                    } => {
                        token_payouts.push(TokenWithdrawalPayoutEvent {
                            bridge_program: Pubkey::new_from_array(bridge),
                            session_bridge: Pubkey::new_from_array(session_bridge),
                            er_token_account: Pubkey::new_from_array(account),
                            l1_destination_token_account: Pubkey::new_from_array(destination),
                            amount,
                            decimals,
                            signature,
                            er_slot: transition.er_slot,
                        });
                    }
                }
            }
        }
        let lock = Arc::clone(&self.bank_operation_lock);
        let _guard = lock.lock().unwrap();
        let bank = self.bank();
        let mut overlay = self.er_account_overlay.write().unwrap();
        if overlay.keys().any(|key| {
            *key != self.manager_keypair.pubkey()
                && *key != WITHDRAWAL_SINK
                && !state.accounts().contains_key(&key.to_bytes())
        }) {
            return Err(std::io::Error::other(
                "retained ER accounts require isolated lineage recovery",
            ));
        }
        self.unsettled_state_store.disable_writes();
        overlay.clear();
        for key in [self.manager_keypair.pubkey(), WITHDRAWAL_SINK] {
            bank.store_account(&key, &AccountSharedData::default());
            overlay.insert(key, AccountSharedData::default());
        }
        let mut delegated = self.delegated_accounts.write().unwrap();
        let mut touched = self.touched_accounts.write().unwrap();
        let mut frozen = self.frozen_accounts.write().unwrap();
        delegated.clear();
        touched.clear();
        frozen.clear();
        for (key, value) in state.accounts() {
            let key = Pubkey::new_from_array(*key);
            let account = value.to_account();
            bank.store_account(&key, &account);
            overlay.insert(key, account);
            touched.insert(key);
            if matches!(
                state.origin(key.to_bytes()),
                Some(AccountOriginV2::Delegated { .. })
            ) {
                delegated.insert(key);
            }
            if state.is_frozen(key.to_bytes()) {
                frozen.insert(key);
            }
        }
        drop(frozen);
        drop(touched);
        drop(delegated);
        drop(overlay);
        self._tx_client
            .restore_processed_signatures(recovered_signatures);
        *self.withdrawal_payout_events.write().unwrap() = sol_payouts;
        *self.token_withdrawal_payout_events.write().unwrap() = token_payouts;
        self._tx_client.install_lineage_store_v2(store);
        self.publish_bank_for_rpc();
        Ok(())
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    pub fn reconcile_checkpoint_v2(&self, l1_root: &Bank) -> std::io::Result<bool> {
        use crate::continuity_v2::{AccountOriginV2, SettlementEffectV2};
        let Some(store) = self._tx_client.lineage_store_v2() else {
            return Ok(false);
        };
        let lock = Arc::clone(&self.bank_operation_lock);
        let _guard = lock.lock().unwrap();
        let mut store = store.lock().unwrap();
        let (session, frame) =
            crate::lineage_l1_v2::session_from_l1_v2(l1_root, &self.portal_program_id)?
                .ok_or_else(|| std::io::Error::other("active continuity session is missing"))?;
        if frame.identity(&self.portal_program_id, &session) != *store.accepted_state().identity() {
            return Err(std::io::Error::other("active continuity session changed"));
        }
        let actual = crate::lineage_l1_v2::checkpoint_head_from_l1_v2(
            l1_root,
            &self.portal_program_id,
            &session,
            &frame,
        )?;
        let Some((head, checkpoint)) = actual else {
            if store.accepted_head().is_some() {
                return Err(std::io::Error::other("accepted L1 lineage disappeared"));
            }
            return Ok(false);
        };
        if store.accepted_head() != Some(&head) {
            store.record_accepted(head.clone())?;
        }
        if !store.sealed().is_some_and(|sealed| sealed.accepted)
            || checkpoint.status != northstar_portal::CheckpointStatus::Settled
            || frame.base.settlement_status != northstar_portal::SettlementStatus::Idle
            || frame.base.last_settled_er_slot != head.er_slot
        {
            return Ok(false);
        }
        // Verify only the prefix named by the finalized L1 head. The live successor may
        // have since changed the same accounts or created additional payout effects.
        let state = store.accepted_state();
        let context = state
            .identity()
            .commitment(crate::continuity_v2::hash_parts)
            .map_err(std::io::Error::other)?;
        let mut expected_tokens = std::collections::BTreeMap::new();
        for transition in store.pending_transitions() {
            for effect in &transition.settlement_effects {
                match borsh::from_slice::<SettlementEffectV2>(effect)? {
                    SettlementEffectV2::SolWithdrawal {
                        source,
                        cumulative_withdrawn,
                        ..
                    } => {
                        let Some(AccountOriginV2::SolReceipt { receipt }) = state.origin(source)
                        else {
                            return Err(std::io::Error::other("settled SOL source has no receipt"));
                        };
                        let account = l1_root
                            .get_account(&Pubkey::new_from_array(receipt))
                            .ok_or_else(|| {
                                std::io::Error::other("settled SOL receipt is missing")
                            })?;
                        let receipt: northstar_portal::DepositReceiptV2 =
                            borsh::from_slice(account.data())?;
                        if account.owner() != &self.portal_program_id
                            || receipt.session_context != context
                            || receipt.base.recipient.to_bytes() != source
                            || receipt.base.session != session
                            || receipt.discriminator
                                != northstar_portal::DepositReceiptV2::DISCRIMINATOR
                            || !receipt.base.is_valid()
                            || receipt.base.withdrawn < cumulative_withdrawn
                        {
                            return Ok(false);
                        }
                    }
                    SettlementEffectV2::TokenWithdrawal {
                        bridge,
                        session_bridge,
                        account,
                        destination,
                        amount,
                        decimals,
                        ..
                    } => {
                        let total = expected_tokens
                            .entry((bridge, session_bridge, account, destination, decimals))
                            .or_insert(0u64);
                        *total = total
                            .checked_add(amount)
                            .ok_or_else(|| std::io::Error::other("token effect total overflow"))?;
                    }
                }
            }
        }
        let plan = store.settlement_plan()?;
        let mut planned_tokens = std::collections::BTreeMap::new();
        if let Some(plan) = &plan {
            for withdrawal in &plan.token_withdrawals {
                let total = planned_tokens
                    .entry((
                        withdrawal.bridge_program.to_bytes(),
                        withdrawal.session_bridge.to_bytes(),
                        withdrawal.er_token_account.to_bytes(),
                        withdrawal.l1_destination_token_account.to_bytes(),
                        withdrawal.decimals,
                    ))
                    .or_insert(0u64);
                *total = total
                    .checked_add(withdrawal.amount)
                    .ok_or_else(|| std::io::Error::other("token payout total overflow"))?;
            }
        }
        if expected_tokens != planned_tokens {
            return Err(std::io::Error::other(
                "sealed token payout plan differs from effects",
            ));
        }
        if let Some(plan) = &plan {
            if !self.token_payouts_complete_v2(
                l1_root,
                Pubkey::new_from_array(head.checkpoint),
                &plan.token_withdrawals,
            )? {
                return Ok(false);
            }
        }
        store.record_settled(&head)?;
        let (sol, tokens) = store.pending_payout_events()?;
        *self.withdrawal_payout_events.write().unwrap() = sol;
        *self.token_withdrawal_payout_events.write().unwrap() = tokens;
        info!(
            "Portal checkpoint settlement reconciled er_slot={} finalized_l1_slot={}",
            head.er_slot,
            l1_root.slot()
        );
        Ok(true)
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    pub fn process_l1_ingress_v2(
        &self,
        l1_root: &Bank,
    ) -> std::io::Result<Option<northstar_zk_types::continuity::IngressRecordV2>> {
        use {
            crate::continuity_v2::{AccountOriginV2, RecordedTransitionV2, TransitionPayloadV2},
            northstar_zk_types::continuity::{IngressPayloadV2, IngressRecordV2},
        };
        let Some(store) = self._tx_client.lineage_store_v2() else {
            return Ok(None);
        };
        let lock = Arc::clone(&self.bank_operation_lock);
        let _guard = lock.lock().unwrap();
        let mut store = store.lock().unwrap();
        let mut candidate = store.working_state()?;
        let session_key = Pubkey::new_from_array(candidate.identity().session);
        let session = l1_root
            .get_account(&session_key)
            .ok_or_else(|| std::io::Error::other("finalized v2 session is missing"))?;
        let frame: northstar_portal::SessionV2 = borsh::from_slice(session.data())?;
        if session.owner() != &self.portal_program_id
            || !frame.is_valid()
            || frame.identity(&self.portal_program_id, &session_key) != *candidate.identity()
        {
            return Err(std::io::Error::other(
                "finalized v2 session identity differs",
            ));
        }
        let context = candidate
            .identity()
            .commitment(crate::continuity_v2::hash_parts)
            .map_err(std::io::Error::other)?;
        let pending = frame
            .ingress_count
            .checked_sub(candidate.ingress_count())
            .ok_or_else(|| std::io::Error::other("finalized ingress head regressed"))?;
        self._tx_client.set_pending_ingress_v2(pending);
        let bank = self.bank();
        let capacity = store.admission_capacity(bank.slot()).min(8);
        let mut transitions = Vec::new();
        let mut changed = HashSet::new();
        let mut token = None;
        for _ in 0..capacity {
            if candidate.ingress_count() == frame.ingress_count {
                break;
            }
            let sequence = candidate
                .ingress_count()
                .checked_add(1)
                .ok_or_else(|| std::io::Error::other("ingress sequence exhausted"))?;
            let (record_key, bump) = northstar_portal::find_ingress_record_v2_pda(
                &self.portal_program_id,
                &context,
                sequence,
            );
            let record_account = l1_root
                .get_account(&record_key)
                .ok_or_else(|| std::io::Error::other("finalized ingress record is missing"))?;
            if record_account.owner() != &self.portal_program_id || record_account.executable() {
                return Err(std::io::Error::other("ingress record owner differs"));
            }
            let record: IngressRecordV2 = borsh::from_slice(record_account.data())?;
            record
                .validate_next(
                    context,
                    candidate.ingress_count(),
                    candidate.ingress_root(),
                    crate::continuity_v2::hash_parts,
                )
                .map_err(std::io::Error::other)?;
            if record.bump != bump
                || record.l1_slot > l1_root.slot()
                || (sequence == frame.ingress_count && record.root != frame.ingress_root)
            {
                return Err(std::io::Error::other("ingress prefix binding differs"));
            }
            if matches!(record.payload, IngressPayloadV2::TokenDeposit { .. }) {
                token = Some(record);
                break;
            }
            let data = if let IngressPayloadV2::Delegation {
                account,
                record: source,
                owner,
                ..
            } = record.payload
            {
                let key = Pubkey::new_from_array(account);
                let physical = l1_root
                    .get_account(&key)
                    .ok_or_else(|| std::io::Error::other("delegated input is missing"))?;
                let (expected, expected_bump) =
                    northstar_portal::find_delegation_record_pda(&self.portal_program_id, &key);
                let binding = l1_root
                    .get_account(&expected)
                    .ok_or_else(|| std::io::Error::other("delegation binding is missing"))?;
                let parsed: northstar_portal::DelegationRecord = borsh::from_slice(binding.data())?;
                if source != expected.to_bytes()
                    || binding.owner() != &self.portal_program_id
                    || physical.owner() != &self.portal_program_id
                    || physical.executable()
                    || !parsed.is_valid()
                    || parsed.bump != expected_bump
                    || parsed.grid_id != candidate.identity().grid_id
                    || parsed.owner_program.to_bytes() != owner
                    || !l1_root
                        .get_account(&Pubkey::new_from_array(owner))
                        .is_some_and(|program| program.executable())
                {
                    return Err(std::io::Error::other("delegated input binding differs"));
                }
                physical.data().to_vec()
            } else {
                vec![]
            };
            let before = candidate.opening().map_err(std::io::Error::other)?;
            candidate
                .apply_ingress(&record, &data)
                .map_err(std::io::Error::other)?;
            changed.insert(Pubkey::new_from_array(record.payload.account()));
            transitions.push(RecordedTransitionV2 {
                er_slot: bank.slot(),
                before,
                after: candidate.opening().map_err(std::io::Error::other)?,
                payload: TransitionPayloadV2::Ingress {
                    record,
                    account_data: data,
                },
                readonly_l1_values: vec![],
                settlement_effects: vec![],
            });
        }
        if !transitions.is_empty() {
            store.append_batch(transitions)?;
            let mut overlay = self.er_account_overlay.write().unwrap();
            let mut delegated = self.delegated_accounts.write().unwrap();
            let mut touched = self.touched_accounts.write().unwrap();
            let mut frozen = self.frozen_accounts.write().unwrap();
            for key in changed {
                if let Some(value) = candidate.accounts().get(&key.to_bytes()) {
                    let account = value.to_account();
                    bank.store_account(&key, &account);
                    overlay.insert(key, account);
                    touched.insert(key);
                    if matches!(
                        candidate.origin(key.to_bytes()),
                        Some(AccountOriginV2::Delegated { .. })
                    ) {
                        delegated.insert(key);
                    }
                    if candidate.is_frozen(key.to_bytes()) {
                        frozen.insert(key);
                    } else {
                        frozen.remove(&key);
                    }
                } else {
                    bank.store_account(&key, &l1_root.get_account(&key).unwrap_or_default());
                    overlay.remove(&key);
                    delegated.remove(&key);
                    touched.remove(&key);
                    frozen.remove(&key);
                }
            }
            drop(frozen);
            drop(touched);
            drop(delegated);
            drop(overlay);
            self.hydrate_delegated_owner_programs_from_l1(l1_root, &bank, "v2 ingress");
            self.publish_bank_for_rpc();
        }
        self._tx_client.set_pending_ingress_v2(
            frame
                .ingress_count
                .saturating_sub(candidate.ingress_count()),
        );
        Ok(token)
    }

    pub fn checkpoint_artifact_v2(&self) -> Option<crate::checkpoint_v2::CheckpointArtifactV2> {
        self._tx_client.checkpoint_artifact_v2()
    }

    pub fn configure_unsettled_state(&self, dir: PathBuf) {
        self.unsettled_state_store.configure(dir);
    }

    pub fn begin_unsettled_session(
        &self,
        identity: UnsettledSessionIdentity,
    ) -> std::io::Result<RecoveryOutcome> {
        self.unsettled_state_store.begin_session(identity)
    }

    pub fn enable_unsettled_writes(&self) {
        self.unsettled_state_store.enable_writes();
    }

    pub fn restore_unsettled_state(&self, recovered: RecoveredUnsettledState) {
        if recovered.accounts.is_empty()
            && recovered.touched_accounts.is_empty()
            && recovered.payout_events.is_empty()
            && recovered.token_payout_events.is_empty()
            && recovered.processed_signatures.is_empty()
        {
            return;
        }
        let _bank_operation_guard = self.bank_operation_lock.lock().unwrap();
        let bank = self.bank();
        for (pubkey, account) in &recovered.accounts {
            bank.store_account(pubkey, account);
        }
        self.er_account_overlay
            .write()
            .unwrap()
            .extend(recovered.accounts);
        self.touched_accounts
            .write()
            .unwrap()
            .extend(recovered.touched_accounts);
        *self.withdrawal_payout_events.write().unwrap() = recovered.payout_events;
        *self.token_withdrawal_payout_events.write().unwrap() = recovered.token_payout_events;
        self._tx_client
            .restore_processed_signatures(recovered.processed_signatures);
        self.publish_bank_for_rpc();
    }

    pub fn clear_unsettled_state(&self) {
        if let Err(err) = self.unsettled_state_store.clear() {
            warn!("Failed to clear persisted unsettled ER state: {err}");
        }
    }

    fn persist_unsettled_update(
        &self,
        accounts: &[(Pubkey, AccountSharedData)],
        touched_accounts: &[Pubkey],
        payout_events: Option<&[WithdrawalPayoutEvent]>,
    ) {
        let token_payout_events = self.token_withdrawal_payout_events.read().unwrap().clone();
        if let Err(err) = self.unsettled_state_store.append_update(
            accounts,
            touched_accounts,
            payout_events,
            Some(&token_payout_events),
            &[],
        ) {
            self.active.store(false, Ordering::Relaxed);
            warn!("Failed to persist ER state mutation; deactivating ER: {err}");
        }
    }

    /// Sonic: Get a clone of the session PDA Arc for sharing with RPC.
    pub fn session_pda(&self) -> Arc<RwLock<Option<Pubkey>>> {
        self.session_pda.clone()
    }

    /// Sonic: Update latest L1 slot observed by the NorthStar sync loop.
    pub fn update_latest_l1_slot(&self, slot: Slot) {
        self.sync_status.update_latest_l1_slot(slot);
    }

    pub(crate) fn set_checkpoint_error(&self, error: Option<&str>) {
        self.sync_status.set_checkpoint_error(error);
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    pub(crate) fn quarantine_checkpoint(&self, error: &str) {
        self.active.store(false, Ordering::Release);
        self.sync_status.set_checkpoint_error(Some(error));
    }

    /// Sonic: Mark L1 events synced through `slot`.
    pub fn mark_synced_through(&self, slot: Slot) {
        self.sync_status.mark_synced_through(slot);
    }

    pub fn bank(&self) -> Arc<Bank> {
        self.bank_forks.read().unwrap().working_bank()
    }

    pub fn checkpoint_artifact_v1(&self) -> Option<CheckpointArtifactV1> {
        self._tx_client.checkpoint_artifact_v1()
    }

    pub fn set_history_observer(
        &self,
        observer: Arc<dyn solana_rpc::er_history::ErHistoryObserver>,
    ) {
        self.er_history_store.set_observer(observer);
    }

    #[cfg(feature = "proof-coordinator")]
    pub(crate) fn replay_history(&self) -> Arc<ErHistoryStore> {
        self.er_history_store.clone()
    }

    pub fn seal_checkpoint_if_nonempty(&self) -> bool {
        self._tx_client.seal_checkpoint_if_nonempty()
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    pub(crate) fn seal_for_settlement_v2(
        &self,
        session: Pubkey,
        prepare: impl FnOnce(
            &Pubkey,
            SealedSettlementInputs,
        ) -> std::io::Result<crate::settlement::SettlementPlan>,
    ) -> std::io::Result<bool> {
        let lineage = self
            .lineage_store_v2()
            .ok_or_else(|| std::io::Error::other("lineage store missing"))?;
        self._tx_client
            .seal_checkpoint_v2(&lineage, |checkpoint, slot, state| {
                prepare(
                    checkpoint,
                    self.prefix_settlement_inputs(session, slot, state),
                )
                .map(Some)
            })
    }

    pub fn consume_checkpoint_artifact_v1(&self, er_slot: Slot) -> bool {
        self._tx_client.consume_checkpoint_artifact_v1(er_slot)
    }

    #[cfg(test)]
    pub(crate) fn install_checkpoint_artifact_v1(&self, artifact: CheckpointArtifactV1) {
        self._tx_client.install_checkpoint_artifact_v1(artifact);
    }

    pub fn shutdown(&mut self) {
        info!("Shutting down EphemeralRuntime at {}", self.rpc_addr);
        // Stop slot advancer first
        self.advancer_exit.store(true, Ordering::Relaxed);
        if let Some(advancer) = self.slot_advancer.take() {
            advancer.join();
        }
        // Stop TPU
        if let Some(mut tpu) = self.tpu.take() {
            tpu.shutdown();
        }
        // Stop PubSub (Trigger drop cancels the Tripwire)
        drop(self.pubsub_trigger.take());
        if let Some(pubsub) = self.pubsub_service.take() {
            let _ = pubsub.close();
        }
        // Then stop RPC service
        self.rpc_exit.store(true, Ordering::Relaxed);
        if let Some(rpc_service) = self.rpc_service.take() {
            let _ = rpc_service.join();
        }
        drop(self.retired_bank_forks_sender.take());
        if let Some(reaper) = self.retired_bank_forks_reaper.take() {
            let _ = reaper.join();
        }
        info!("EphemeralRuntime shutdown complete");
    }

    /// Sonic: Reset the ephemeral bank to a fresh fork from a new L1 root bank.
    /// Stops the old SlotAdvancer, swaps BankForks in-place (same Arc, new contents),
    /// clears session state, and starts a new SlotAdvancer.
    /// Called when a new session opens to get a fresh L1 snapshot.
    pub fn reset_to_new_parent(&mut self, parent_bank: Arc<Bank>) {
        self.reset_to_new_parent_with_slot_floor(parent_bank, 0);
    }

    pub(crate) fn reset_to_new_parent_with_slot_floor(
        &mut self,
        parent_bank: Arc<Bank>,
        slot_floor: Slot,
    ) {
        self.sync_status.update_latest_l1_slot(parent_bank.slot());
        self.sync_status.mark_synced_through(parent_bank.slot());

        // 1. Stop old slot advancer
        self.advancer_exit.store(true, Ordering::Relaxed);
        if let Some(advancer) = self.slot_advancer.take() {
            advancer.join();
        }

        let initial_bank = {
            let bank_operation_lock = self.bank_operation_lock.clone();
            let _bank_operation_guard = bank_operation_lock.lock().unwrap();

            // 2. Create new ephemeral bank from current L1 root
            let old_er_bank = self.bank_forks.read().unwrap().working_bank();
            let current_er_tip = old_er_bank.slot();
            let ephemeral_slot = Self::er_slot_for(&parent_bank)
                .max(current_er_tip.saturating_add(1))
                .max(slot_floor.saturating_add(1));
            info!(
                "reset_to_new_parent: parent_slot={}, ephemeral_slot={}, parent_epoch={}",
                parent_bank.slot(),
                ephemeral_slot,
                parent_bank.epoch(),
            );
            let recent_blockhash_max_age =
                crate::er_recent_blockhash_max_age_for_slot_duration(self.slot_duration);
            let mut bank = Bank::new_from_parent_ephemeral_isolated(
                parent_bank.clone(),
                SlotLeader::default(),
                ephemeral_slot,
            );
            bank.configure_er(&self.settings.er_fee_structure, recent_blockhash_max_age);
            let carried_blockhashes = bank.carry_forward_blockhashes_from(&old_er_bank);
            if carried_blockhashes > 0 {
                debug!("Carried {carried_blockhashes} ER recent blockhash(es) across reset");
            }
            bank.set_callback(Some(Box::new(ErBankDropCallback)));
            info!(
                "reset_to_new_parent: ER fees configured at {} lamports/signature",
                self.settings.er_fee_structure.lamports_per_signature
            );
            info!(
                "reset_to_new_parent: ER bank created, slot={}, epoch={}",
                bank.slot(),
                bank.epoch(),
            );
            Self::prepare_initial_working_bank(&bank);

            let new_bf_arc = BankForks::new_rw_arc_ephemeral(bank);

            // 3. Keep new L1 anchor alive even if ER root later severs its
            // parent link to keep ER chains shallow.
            self._tx_client
                .set_l1_delegation_bank(parent_bank.clone(), self.settings.grid_id);
            self.l1_anchor_bank = parent_bank;

            // 4. Clear and rehydrate session state from existing L1
            // delegations before publishing the new BankForks. `AccountDelegated`
            // events are emitted only when the record is created, so close/open
            // reset must not depend on seeing those historical events again.
            self.initial_account_snapshots.clear();
            self.delegated_accounts.write().unwrap().clear();
            self.frozen_accounts.write().unwrap().clear();
            self.undelegation_requests.write().unwrap().clear();
            self.touched_accounts.write().unwrap().clear();
            self.er_account_overlay.write().unwrap().clear();
            // Sonic: Hotfix: skip historical delegation hydration on the reset hot path.
            // Scanning all L1 accounts can stall the NorthStar thread on devnet-sized
            // AccountsDB when no program-id index is available. Fresh AccountDelegated
            // events still hydrate newly delegated accounts after the session is reopened.
            let accounts: Vec<(Pubkey, AccountSharedData, Slot)> = Vec::new();

            let hydrated_delegations = accounts
                .into_iter()
                .filter(|(_, account, _)| account.owner() == &self.portal_program_id)
                .filter_map(|(pubkey, account, _slot)| {
                    let (record_pubkey, _) =
                        Self::delegation_record_pda(&self.portal_program_id, &pubkey);
                    let record_account = self.l1_anchor_bank.get_account(&record_pubkey)?;
                    let Some(crate::portal_state::PortalAccount::DelegationRecord(record)) =
                        crate::portal_state::try_parse_raw_portal_account(record_account.data())
                    else {
                        warn!("Delegation record {record_pubkey} has invalid account data");
                        return None;
                    };
                    if record.grid_id != self.settings.grid_id {
                        return None;
                    }

                    let owner_program = record.owner_program;
                    let mut effective_account = account.clone();
                    effective_account.set_owner(owner_program);

                    let owner_program_account = match self
                        .l1_anchor_bank
                        .get_account(&owner_program)
                    {
                        Some(program_account) => {
                            let programdata = match (
                                program_account.owner() == &bpf_loader_upgradeable::id(),
                                program_account.state(),
                            ) {
                                (
                                    true,
                                    Ok(UpgradeableLoaderState::Program {
                                        programdata_address,
                                    }),
                                ) => match self.l1_anchor_bank.get_account(&programdata_address) {
                                    Some(programdata_account) => {
                                        Some((programdata_address, programdata_account))
                                    }
                                    None => {
                                        warn!(
                                            "Cannot hydrate owner program {owner_program}: \
                                             programdata account {programdata_address} not found \
                                             on L1"
                                        );
                                        None
                                    }
                                },
                                (true, Ok(_)) => {
                                    warn!(
                                        "Cannot hydrate owner program {owner_program}: \
                                         upgradeable-loader account is not Program state"
                                    );
                                    None
                                }
                                (true, Err(err)) => {
                                    warn!(
                                        "Cannot hydrate owner program {owner_program}: failed to \
                                         parse upgradeable-loader state: {err:?}"
                                    );
                                    None
                                }
                                _ => None,
                            };
                            Some((owner_program, program_account, programdata))
                        }
                        None => {
                            warn!(
                                "Cannot hydrate owner program {owner_program}: program account \
                                 not found on L1"
                            );
                            None
                        }
                    };

                    Some((pubkey, account, effective_account, owner_program_account))
                })
                .collect::<Vec<_>>();

            {
                let er_bank = new_bf_arc.read().unwrap().working_bank();
                let mut seen_owner_programs = HashSet::new();

                let account_writes = hydrated_delegations
                    .iter()
                    .flat_map(
                        |(pubkey, _account, effective_account, owner_program_account)| {
                            let owner_program_accounts = owner_program_account
                                .as_ref()
                                .filter(|(owner_program, _, _)| {
                                    seen_owner_programs.insert(*owner_program)
                                })
                                .into_iter()
                                .flat_map(|(owner_program, program_account, programdata)| {
                                    std::iter::once((owner_program, program_account)).chain(
                                        programdata.as_ref().map(
                                            |(programdata_address, programdata_account)| {
                                                (programdata_address, programdata_account)
                                            },
                                        ),
                                    )
                                });

                            std::iter::once((pubkey, effective_account))
                                .chain(owner_program_accounts)
                        },
                    )
                    .collect::<Vec<_>>();
                if !account_writes.is_empty() {
                    er_bank.store_accounts((er_bank.slot(), account_writes.as_slice()), None);
                }
                Self::remove_reloadable_programs_from_cache(
                    &er_bank,
                    "reset hydration",
                    hydrated_delegations
                        .iter()
                        .filter_map(|(_, _, _, owner_program_account)| {
                            owner_program_account.as_ref().map(
                                |(owner_program, program_account, _)| {
                                    (*owner_program, program_account)
                                },
                            )
                        }),
                );

                // Sonic: RPC bank lookup can fall back to BankForks::root_bank while
                // the commitment cache still points at an old ER slot during reset.
                // Publish only a frozen root so sendTransaction preflight simulation
                // never observes an unfrozen bank.
                er_bank.freeze();
                self.er_history_store.finalize_slot(&er_bank);
            }

            self.initial_account_snapshots.extend(
                hydrated_delegations
                    .iter()
                    .map(|(pubkey, account, _, _)| (*pubkey, account.clone())),
            );
            self.delegated_accounts
                .write()
                .unwrap()
                .extend(hydrated_delegations.iter().map(|(pubkey, _, _, _)| *pubkey));
            self.touched_accounts
                .write()
                .unwrap()
                .extend(hydrated_delegations.iter().map(|(pubkey, _, _, _)| *pubkey));
            self.er_account_overlay.write().unwrap().extend(
                hydrated_delegations
                    .iter()
                    .map(|(pubkey, _, effective_account, _)| (*pubkey, effective_account.clone())),
            );

            let hydrated = hydrated_delegations.len();
            if hydrated > 0 {
                info!("Hydrated {hydrated} existing delegated account(s) from L1 after reset");
            }

            // 5. Swap BankForks in-place — same Arc, new contents.
            //    All holders (RPC service, tx_client) see the new frozen root.
            let new_bf = Arc::try_unwrap(new_bf_arc)
                .unwrap_or_else(|_| panic!("just created, refcount must be 1"))
                .into_inner()
                .expect("lock not poisoned");
            let old_bf = std::mem::replace(&mut *self.bank_forks.write().unwrap(), new_bf);
            self.retire_bank_forks(old_bf);

            // `new_rw_arc_ephemeral()` installed a Weak fork graph pointing at
            // the temporary Arc we just unwrapped. Rebind the isolated ER
            // ProgramCache to the long-lived Arc shared by RPC/TPU/tx client.
            self.bank_forks
                .read()
                .unwrap()
                .root_bank()
                .set_fork_graph_in_program_cache(Arc::downgrade(&self.bank_forks));

            #[cfg(test)]
            if let Some((session_pda, hook)) =
                RESET_AFTER_BANK_FORKS_REPLACE_HOOK.lock().unwrap().as_mut()
            {
                if *session_pda == self.settings.session_pda {
                    hook();
                }
            }

            // 6. Publish frozen ER bank for RPC/preflight, keep fresh child as working bank.
            Self::freeze_and_rotate_bank_for_rpc(
                &self.bank_forks,
                &self.block_commitment_cache,
                &self.optimistically_confirmed_bank,
                Some(&self.rpc_subscriptions),
                &self.er_history_store,
                &self.settings.er_fee_structure,
                recent_blockhash_max_age,
            )
        };

        // 7. Start new slot advancer
        let advancer_exit = Arc::new(AtomicBool::new(false));
        self.advancer_exit = advancer_exit.clone();
        let slot = initial_bank.slot();
        self.slot_advancer = Some(crate::slot_advancer::SlotAdvancer::new_with_history(
            self.bank_forks.clone(),
            self.bank_operation_lock.clone(),
            self.block_commitment_cache.clone(),
            self.optimistically_confirmed_bank.clone(),
            initial_bank,
            crate::slot_advancer::Config {
                slot_duration: self.slot_duration,
                manager_account: Pubkey::default(),
                er_fee_structure: self.settings.er_fee_structure.clone(),
            },
            advancer_exit,
            Some(self.rpc_subscriptions.clone()),
            Some(self.er_history_store.clone()),
        ));

        info!("EphemeralRuntime reset to new L1 parent, ER slot {}", slot);
    }

    fn apply_er_account_overlay_to_bank(&self, bank: &Bank) -> usize {
        let overlay_snapshot = self
            .er_account_overlay
            .read()
            .unwrap()
            .iter()
            .map(|(pubkey, account)| (*pubkey, account.clone()))
            .collect::<Vec<_>>();
        if overlay_snapshot.is_empty() {
            return 0;
        }

        let account_writes = overlay_snapshot
            .iter()
            .map(|(pubkey, account)| (pubkey, account))
            .collect::<Vec<_>>();
        bank.store_accounts((bank.slot(), account_writes.as_slice()), None);
        overlay_snapshot.len()
    }

    /// Sonic: Re-anchor the active ER onto a fresh L1 bank while preserving the
    /// ER-local account overlay. This is the per-L1-block path: stop the slot
    /// advancer, create a fresh ER bank whose parent is the new L1 bank, replay
    /// the thin in-memory ER overlay, publish the bank for RPC, then resume the
    /// advancer if the session is still active.
    pub fn reanchor_to_l1_parent(&mut self, parent_bank: Arc<Bank>) {
        self.sync_status.update_latest_l1_slot(parent_bank.slot());
        self.sync_status.mark_synced_through(parent_bank.slot());

        if !self.is_active() {
            return;
        }

        self.advancer_exit.store(true, Ordering::Relaxed);
        if let Some(advancer) = self.slot_advancer.take() {
            advancer.join();
        }

        let bank_operation_lock = self.bank_operation_lock.clone();
        let _bank_operation_guard = bank_operation_lock.lock().unwrap();

        // ER slot numbers are an ER-local clock. Do not derive the next
        // reanchor slot from L1 slot duration; just keep the ER clock
        // moving forward and far above L1 slots.
        const ER_SLOT_OFFSET: Slot = 1u64 << 40;
        let old_er_bank = self.bank_forks.read().unwrap().working_bank();
        // A send can commit after the advancer's last rotation. Reanchoring
        // carries its writes forward; close its history on the same bank.
        old_er_bank.freeze();
        self.er_history_store.finalize_slot(&old_er_bank);
        let current_er_tip = old_er_bank.slot();
        let ephemeral_slot = if current_er_tip >= ER_SLOT_OFFSET {
            current_er_tip.saturating_add(1)
        } else {
            Self::er_slot_for(&parent_bank)
        };
        info!(
            "reanchor_to_l1_parent: parent_slot={}, ephemeral_slot={}, parent_epoch={}",
            parent_bank.slot(),
            ephemeral_slot,
            parent_bank.epoch(),
        );

        let recent_blockhash_max_age =
            crate::er_recent_blockhash_max_age_for_slot_duration(self.slot_duration);
        let mut bank =
            Bank::new_reanchored_ephemeral(parent_bank.clone(), &old_er_bank, ephemeral_slot);
        bank.configure_er(&self.settings.er_fee_structure, recent_blockhash_max_age);
        let carried_blockhashes = bank.carry_forward_blockhashes_from(&old_er_bank);
        if carried_blockhashes > 0 {
            debug!("Carried {carried_blockhashes} ER recent blockhash(es) across reanchor");
        }
        bank.set_callback(Some(Box::new(ErBankDropCallback)));
        Self::prepare_initial_working_bank(&bank);

        let new_bf_arc = BankForks::new_rw_arc_ephemeral(bank);
        {
            let er_bank = new_bf_arc.read().unwrap().working_bank();
            let overlaid = self.apply_er_account_overlay_to_bank(&er_bank);
            if overlaid > 0 {
                info!("Rehydrated {overlaid} ER overlay account(s) after L1 reanchor");
            }
            let refreshed_owner_programs = self.hydrate_delegated_owner_programs_from_l1(
                &parent_bank,
                &er_bank,
                "reanchor hydration",
            );
            if refreshed_owner_programs > 0 {
                info!(
                    "Rehydrated {refreshed_owner_programs} delegated owner program(s) after L1 \
                     reanchor"
                );
            }

            // Sonic: RPC bank lookup can fall back to BankForks::root_bank while
            // the commitment cache still points at an old ER slot during reanchor.
            // Publish only a frozen root so sendTransaction preflight simulation
            // never observes an unfrozen bank.
            er_bank.freeze();
            self.er_history_store.finalize_slot(&er_bank);
        }
        let new_bf = Arc::try_unwrap(new_bf_arc)
            .unwrap_or_else(|_| panic!("just created, refcount must be 1"))
            .into_inner()
            .expect("lock not poisoned");
        let old_bf = std::mem::replace(&mut *self.bank_forks.write().unwrap(), new_bf);
        self.retire_bank_forks(old_bf);

        self.bank_forks
            .read()
            .unwrap()
            .root_bank()
            .set_fork_graph_in_program_cache(Arc::downgrade(&self.bank_forks));

        #[cfg(test)]
        if let Some((session_pda, hook)) = REANCHOR_AFTER_BANK_FORKS_REPLACE_HOOK
            .lock()
            .unwrap()
            .as_mut()
        {
            if *session_pda == self.settings.session_pda {
                hook();
            }
        }

        self._tx_client
            .set_l1_delegation_bank(parent_bank.clone(), self.settings.grid_id);
        self.l1_anchor_bank = parent_bank;

        let initial_bank = Self::freeze_and_rotate_bank_for_rpc(
            &self.bank_forks,
            &self.block_commitment_cache,
            &self.optimistically_confirmed_bank,
            Some(&self.rpc_subscriptions),
            &self.er_history_store,
            &self.settings.er_fee_structure,
            recent_blockhash_max_age,
        );
        drop(_bank_operation_guard);

        let advancer_exit = Arc::new(AtomicBool::new(false));
        self.advancer_exit = advancer_exit.clone();
        self.slot_advancer = Some(crate::slot_advancer::SlotAdvancer::new_with_history(
            self.bank_forks.clone(),
            self.bank_operation_lock.clone(),
            self.block_commitment_cache.clone(),
            self.optimistically_confirmed_bank.clone(),
            initial_bank,
            crate::slot_advancer::Config {
                slot_duration: self.slot_duration,
                manager_account: Pubkey::default(),
                er_fee_structure: self.settings.er_fee_structure.clone(),
            },
            advancer_exit,
            Some(self.rpc_subscriptions.clone()),
            Some(self.er_history_store.clone()),
        ));
    }

    fn l1_account_for_state_diff(
        &self,
        pubkey: &Pubkey,
        delegated_accounts: &HashSet<Pubkey>,
    ) -> Option<AccountSharedData> {
        let account = self.l1_anchor_bank.get_account(pubkey)?;
        (delegated_accounts.contains(pubkey) && account.owner() == &self.portal_program_id)
            .then(|| {
                Self::effective_delegated_account(
                    &self.l1_anchor_bank,
                    &self.portal_program_id,
                    self.settings.grid_id,
                    pubkey,
                    &account,
                )
            })
            .flatten()
            .or(Some(account))
    }

    /// Compute the ER-vs-L1 account delta as a lattice hash.
    ///
    /// For delegated accounts, the L1 side is normalized back to the original
    /// owner recorded in the delegation PDA. This keeps a freshly delegated but
    /// otherwise untouched account out of the diff; only ER-local state changes
    /// affect the accumulator.
    pub fn state_diff_from_l1(&self) -> ErStateDiff {
        let delegated_accounts = self.delegated_accounts.read().unwrap().clone();
        let accounts = self
            .er_account_overlay
            .read()
            .unwrap()
            .iter()
            .map(|(pubkey, account)| (*pubkey, account.clone()))
            .collect();
        self.diff_accounts(accounts, &delegated_accounts)
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    pub(crate) fn sealed_settlement_inputs(
        &self,
        session: Pubkey,
    ) -> std::io::Result<Option<SealedSettlementInputs>> {
        let Some(store) = self.lineage_store_v2() else {
            return Ok(None);
        };
        let (er_slot, state) = {
            let store = store.lock().unwrap();
            let Some(sealed) = store.sealed() else {
                return Ok(None);
            };
            let state = store
                .sealed_state()?
                .ok_or_else(|| std::io::Error::other("sealed state missing"))?;
            (sealed.er_slot, state)
        };
        Ok(Some(
            self.prefix_settlement_inputs(session, er_slot, &state),
        ))
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    fn prefix_settlement_inputs(
        &self,
        session: Pubkey,
        er_slot: Slot,
        state: &crate::continuity_v2::CommittedStateV2,
    ) -> SealedSettlementInputs {
        let mut delegated = HashSet::new();
        let accounts: Vec<_> = state
            .accounts()
            .iter()
            .map(|(address, value)| {
                let key = Pubkey::new_from_array(*address);
                if matches!(
                    state.origin(*address),
                    Some(crate::continuity_v2::AccountOriginV2::Delegated { .. })
                ) {
                    delegated.insert(key);
                }
                (key, value.to_account())
            })
            .collect();
        let receipts = {
            let _guard = self.bank_operation_lock.lock().unwrap();
            self.receipt_balances_for(
                session,
                &delegated,
                accounts.iter().map(|(k, a)| (k, a)),
                Some(er_slot),
            )
        };
        let diff = self.diff_accounts(accounts, &delegated);
        SealedSettlementInputs {
            er_slot,
            diff,
            delegated,
            receipts,
        }
    }

    fn diff_accounts(
        &self,
        mut accounts: Vec<(Pubkey, AccountSharedData)>,
        delegated_accounts: &HashSet<Pubkey>,
    ) -> ErStateDiff {
        accounts.sort_by_key(|(pubkey, _)| pubkey.to_bytes());
        let diff_accounts = accounts
            .into_iter()
            .filter(|(key, _)| *key != crate::WITHDRAWAL_SINK)
            .filter_map(|(pubkey, er_account)| {
                let l1_account = self.l1_account_for_state_diff(&pubkey, delegated_accounts);
                let l1_lt_hash = l1_account
                    .as_ref()
                    .map(|account| AccountsDb::lt_hash_account(account, &pubkey).0)
                    .unwrap_or_else(LtHash::identity);
                let er_lt_hash = AccountsDb::lt_hash_account(&er_account, &pubkey).0;
                (l1_lt_hash != er_lt_hash).then_some(ErStateDiffAccount {
                    pubkey,
                    l1_account,
                    er_account,
                    l1_lt_hash,
                    er_lt_hash,
                })
            })
            .collect::<Vec<_>>();

        let lt_hash = diff_accounts
            .iter()
            .map(|account_diff| {
                let mut delta = LtHash::identity();
                delta.mix_out(&account_diff.l1_lt_hash);
                delta.mix_in(&account_diff.er_lt_hash);
                delta
            })
            .reduce(|mut accum, delta| {
                accum.mix_in(&delta);
                accum
            })
            .unwrap_or_else(LtHash::identity);

        ErStateDiff {
            accounts: diff_accounts,
            lt_hash,
        }
    }

    /// Returns a clone of the delegated account pubkeys set.
    pub fn delegated_accounts(&self) -> HashSet<Pubkey> {
        self.delegated_accounts.read().unwrap().clone()
    }

    fn settlement_receipt_key(&self, session: &Pubkey, source: &Pubkey) -> Pubkey {
        if let Some(store) = self._tx_client.lineage_store_v2() {
            let store = store.lock().unwrap();
            let context = store
                .accepted_state()
                .identity()
                .commitment(crate::continuity_v2::hash_parts)
                .expect("configured checkpoint identity is valid");
            return northstar_portal::find_deposit_receipt_v2_pda(
                &self.portal_program_id,
                &context,
                source,
            )
            .0;
        }
        northstar_portal::find_deposit_receipt_pda(&self.portal_program_id, session, source).0
    }

    /// Build validator-settled DepositReceipt balance updates from ER-local
    /// system account balances and successful Portal StartWithdrawal events.
    pub fn settlement_receipt_balances(
        &self,
        session_pda: Pubkey,
    ) -> Vec<ReceiptBalanceSettlement> {
        // Payout events are recorded before the account overlay is updated after execution.
        // Keep settlement from classifying that transient combination as stale.
        let _bank_operation_guard = self.bank_operation_lock.lock().unwrap();
        let delegated_accounts = self.delegated_accounts.read().unwrap().clone();
        let overlay = self.er_account_overlay.read().unwrap();
        self.receipt_balances_for(session_pda, &delegated_accounts, overlay.iter(), None)
    }

    fn receipt_balances_for<'a>(
        &self,
        session_pda: Pubkey,
        delegated_accounts: &HashSet<Pubkey>,
        accounts: impl Iterator<Item = (&'a Pubkey, &'a AccountSharedData)>,
        through_er_slot: Option<Slot>,
    ) -> Vec<ReceiptBalanceSettlement> {
        let receipts = accounts
            .filter(|(er_source, account)| {
                !delegated_accounts.contains(er_source)
                    && account.owner() == &solana_sdk_ids::system_program::id()
                    && account.data().is_empty()
            })
            .filter_map(|(er_source, account)| {
                let receipt_pda = self.settlement_receipt_key(&session_pda, er_source);
                let receipt_account = self.l1_anchor_bank.get_account(&receipt_pda)?;
                if receipt_account.owner() != &self.portal_program_id {
                    return None;
                }
                let receipt =
                    northstar_portal::continuity::parse_deposit_receipt(receipt_account.data())
                        .ok()?;
                if receipt.session != session_pda || receipt.recipient != *er_source {
                    return None;
                }
                let escrow_balance = receipt_account.lamports().saturating_sub(
                    self.l1_anchor_bank
                        .get_minimum_balance_for_rent_exemption(receipt_account.data().len()),
                );
                Some((
                    *er_source,
                    account.lamports(),
                    receipt.balance.max(escrow_balance),
                    receipt.withdrawn,
                ))
            })
            .collect::<Vec<_>>();
        let receipt_withdrawn = receipts
            .iter()
            .map(|(er_source, _, _, withdrawn)| (*er_source, *withdrawn))
            .collect::<HashMap<_, _>>();

        let mut payout_events_guard = self.withdrawal_payout_events.write().unwrap();
        payout_events_guard.sort_by(|a, b| {
            a.er_slot
                .cmp(&b.er_slot)
                .then_with(|| a.signature.to_string().cmp(&b.signature.to_string()))
                .then_with(|| a.er_source.to_bytes().cmp(&b.er_source.to_bytes()))
                .then_with(|| a.l1_recipient.to_bytes().cmp(&b.l1_recipient.to_bytes()))
        });
        payout_events_guard.retain(|event| {
            through_er_slot.is_some_and(|slot| event.er_slot > slot)
                || receipt_withdrawn
                    .get(&event.er_source)
                    .map(|withdrawn| event.cumulative_withdrawn > *withdrawn)
                    .unwrap_or(true)
        });
        if payout_events_guard.len() > MAX_WITHDRAWAL_PAYOUT_EVENTS {
            warn!(
                "pending withdrawal payout events exceed safe retention limit ({} > {}); \
                 deactivating ER until settlement catches up",
                payout_events_guard.len(),
                MAX_WITHDRAWAL_PAYOUT_EVENTS,
            );
            self.active.store(false, Ordering::Relaxed);
        }
        let payout_events: Vec<_> = payout_events_guard
            .iter()
            .filter(|event| through_er_slot.is_none_or(|slot| event.er_slot <= slot))
            .cloned()
            .collect();
        drop(payout_events_guard);

        let mut receipt_balances = Vec::new();
        let mut stale_payout_events = Vec::new();
        for (er_source, er_balance, receipt_balance, receipt_withdrawn) in receipts {
            let mut current_withdrawn = receipt_withdrawn;
            let mut remaining_net_payout = receipt_balance.saturating_sub(er_balance);
            for event in payout_events
                .iter()
                .filter(|event| event.er_source == er_source)
            {
                if event.lamports > remaining_net_payout {
                    warn!(
                        "dropping stale ER SOL payout event not covered by source net delta: \
                         er_source={}, l1_recipient={}, lamports={}, remaining_net_payout={}",
                        er_source, event.l1_recipient, event.lamports, remaining_net_payout
                    );
                    stale_payout_events.push(event.clone());
                    continue;
                }
                remaining_net_payout = remaining_net_payout.saturating_sub(event.lamports);

                let next_withdrawn = event.cumulative_withdrawn;
                if next_withdrawn <= current_withdrawn {
                    continue;
                }
                let payout_lamports = next_withdrawn.saturating_sub(current_withdrawn);
                if payout_lamports > 0 {
                    receipt_balances.push(ReceiptBalanceSettlement {
                        receipt: self.settlement_receipt_key(&session_pda, &er_source),
                        er_source,
                        l1_recipient: event.l1_recipient,
                        balance: er_balance,
                        withdrawn: next_withdrawn,
                        payout_lamports,
                    });
                }
                current_withdrawn = next_withdrawn;
            }
        }

        if !stale_payout_events.is_empty() {
            self.withdrawal_payout_events
                .write()
                .unwrap()
                .retain(|event| !stale_payout_events.contains(event));
        }

        let persisted_payout_events = self.withdrawal_payout_events.read().unwrap().clone();
        self.persist_unsettled_update(&[], &[], Some(&persisted_payout_events));
        receipt_balances.sort_by(|a, b| {
            a.er_source
                .to_bytes()
                .cmp(&b.er_source.to_bytes())
                .then_with(|| a.withdrawn.cmp(&b.withdrawn))
                .then_with(|| a.l1_recipient.to_bytes().cmp(&b.l1_recipient.to_bytes()))
        });
        receipt_balances
    }

    pub fn settlement_token_withdrawals(
        &self,
        through_er_slot: Slot,
    ) -> Vec<TokenWithdrawalSettlement> {
        let mut events = self
            .token_withdrawal_payout_events
            .read()
            .unwrap()
            .iter()
            .filter(|event| event.er_slot <= through_er_slot)
            .cloned()
            .collect::<Vec<_>>();
        events.sort_by(|a, b| {
            a.er_slot
                .cmp(&b.er_slot)
                .then_with(|| a.signature.to_string().cmp(&b.signature.to_string()))
                .then_with(|| {
                    a.er_token_account
                        .to_bytes()
                        .cmp(&b.er_token_account.to_bytes())
                })
        });
        let mut cumulative_by_bridge = HashMap::<Pubkey, u64>::new();
        let mut settlements = Vec::new();
        let Some(active_session) = *self.session_pda.read().unwrap() else {
            return settlements;
        };
        for event in events {
            let Some(session_bridge_account) =
                self.l1_anchor_bank.get_account(&event.session_bridge)
            else {
                continue;
            };
            if session_bridge_account.owner() != &self.portal_program_id {
                continue;
            }
            let Some(crate::portal_state::PortalAccount::SessionBridge(bridge)) =
                crate::portal_state::try_parse_raw_portal_account(session_bridge_account.data())
            else {
                continue;
            };
            if bridge.bridge_program != event.bridge_program || bridge.session != active_session {
                continue;
            }
            let Some(mint_account) = self.l1_anchor_bank.get_account(&bridge.mint) else {
                continue;
            };
            if mint_account.owner() != &bridge.token_program {
                continue;
            }
            let Ok(mint_state) = Mint::unpack(mint_account.data()) else {
                continue;
            };
            let vault = bridge.vault;
            let Some(vault_account) = self.l1_anchor_bank.get_account(&vault) else {
                continue;
            };
            let Ok(vault_state) = borsh::from_slice::<northstar_token_bridge::state::TokenVault>(
                vault_account.data(),
            ) else {
                continue;
            };
            if vault_account.owner() != &bridge.bridge_program
                || !vault_state.is_valid()
                || vault_state.session_bridge != event.session_bridge.to_bytes()
                || vault_state.mint != bridge.mint.to_bytes()
                || vault_state.token_program != bridge.token_program.to_bytes()
            {
                continue;
            }

            let cumulative = cumulative_by_bridge
                .entry(event.session_bridge)
                .or_insert(0);
            let Some(next_cumulative) = cumulative.checked_add(event.amount) else {
                continue;
            };
            if next_cumulative > vault_state.deposited {
                warn!(
                    "Ignoring token withdrawal exceeding vault deposits: bridge={}, withdrawn={}, \
                     deposited={}",
                    event.session_bridge, next_cumulative, vault_state.deposited
                );
                continue;
            }
            let payout = next_cumulative.saturating_sub((*cumulative).max(vault_state.withdrawn));
            *cumulative = next_cumulative;
            if payout == 0 {
                continue;
            }

            settlements.push(TokenWithdrawalSettlement {
                bridge_program: event.bridge_program,
                session_bridge: event.session_bridge,
                er_token_account: event.er_token_account,
                vault,
                vault_token_account: Pubkey::new_from_array(vault_state.vault_token_account),
                l1_destination_token_account: event.l1_destination_token_account,
                mint: bridge.mint,
                token_program: bridge.token_program,
                amount: payout,
                withdrawn: next_cumulative,
                decimals: mint_state.decimals,
            });
        }
        settlements
    }

    /// Returns the initial snapshot of a delegated account.
    pub fn initial_account_snapshot(&self, pubkey: &Pubkey) -> Option<&AccountSharedData> {
        self.initial_account_snapshots.get(pubkey)
    }

    fn is_reloadable_program_account(account: &AccountSharedData) -> bool {
        PROGRAM_OWNERS.contains(account.owner())
    }

    fn remove_reloadable_programs_from_cache<'a>(
        bank: &Bank,
        context: &str,
        programs: impl IntoIterator<Item = (Pubkey, &'a AccountSharedData)>,
    ) {
        let mut reloadable = Vec::new();
        let mut skipped = Vec::new();
        for (program_id, account) in programs {
            if Self::is_reloadable_program_account(account) {
                reloadable.push(program_id);
            } else {
                skipped.push((program_id, *account.owner()));
            }
        }

        if !reloadable.is_empty() {
            debug!(
                "ER ProgramCache invalidation ({context}): removing reloadable programs \
                 {reloadable:?}"
            );
            bank.remove_programs_from_cache(reloadable);
        }
        if !skipped.is_empty() {
            debug!(
                "ER ProgramCache invalidation ({context}): keeping non-reloadable/native programs \
                 {skipped:?}"
            );
        }
    }

    fn publish_bank_for_rpc(&self) {
        Self::freeze_and_rotate_bank_for_rpc(
            &self.bank_forks,
            &self.block_commitment_cache,
            &self.optimistically_confirmed_bank,
            Some(&self.rpc_subscriptions),
            &self.er_history_store,
            &self.settings.er_fee_structure,
            crate::er_recent_blockhash_max_age_for_slot_duration(self.slot_duration),
        );
    }

    fn hydrate_delegated_owner_programs_from_l1(
        &self,
        l1_bank: &Bank,
        er_bank: &Bank,
        cache_context: &str,
    ) -> usize {
        let delegated_accounts = self.delegated_accounts.read().unwrap();

        let updates = delegated_accounts
            .iter()
            .filter_map(|delegated_account| {
                let (record_pubkey, _) =
                    Self::delegation_record_pda(&self.portal_program_id, delegated_account);
                let record_account = l1_bank.get_account(&record_pubkey)?;
                match crate::portal_state::try_parse_raw_portal_account(record_account.data()) {
                    Some(crate::portal_state::PortalAccount::DelegationRecord(record))
                        if record.grid_id == self.settings.grid_id =>
                    {
                        Some(record.owner_program)
                    }
                    Some(crate::portal_state::PortalAccount::DelegationRecord(_)) => None,
                    _ => {
                        warn!("Delegation record {record_pubkey} has invalid account data");
                        None
                    }
                }
            })
            .collect::<HashSet<_>>()
            .into_iter()
            .filter_map(|owner_program| {
                let Some(program_account) = l1_bank.get_account(&owner_program) else {
                    warn!(
                        "Cannot refresh owner program {owner_program}: program account not found \
                         on L1"
                    );
                    return None;
                };

                let programdata = match (
                    program_account.owner() == &bpf_loader_upgradeable::id(),
                    program_account.state(),
                ) {
                    (
                        true,
                        Ok(UpgradeableLoaderState::Program {
                            programdata_address,
                        }),
                    ) => match l1_bank.get_account(&programdata_address) {
                        Some(programdata_account) => {
                            Some((programdata_address, programdata_account))
                        }
                        None => {
                            warn!(
                                "Cannot refresh owner program {owner_program}: programdata \
                                 account {programdata_address} not found on L1"
                            );
                            return None;
                        }
                    },
                    (true, Err(err)) => {
                        warn!(
                            "Cannot refresh owner program {owner_program}: failed to parse \
                             upgradeable-loader state: {err:?}"
                        );
                        None
                    }
                    _ => None,
                };

                let program_changed =
                    er_bank.get_account(&owner_program).as_ref() != Some(&program_account);
                let programdata_changed = programdata.as_ref().is_some_and(
                    |(programdata_address, programdata_account)| {
                        er_bank.get_account(programdata_address).as_ref()
                            != Some(programdata_account)
                    },
                );

                (program_changed || programdata_changed).then_some((
                    owner_program,
                    program_account,
                    programdata,
                ))
            })
            .collect::<Vec<_>>();

        let updated_accounts = updates
            .iter()
            .flat_map(|(owner_program, program_account, programdata)| {
                std::iter::once((owner_program, program_account)).chain(programdata.as_ref().map(
                    |(programdata_address, programdata_account)| {
                        (programdata_address, programdata_account)
                    },
                ))
            })
            .collect::<Vec<_>>();
        er_bank.store_accounts((er_bank.slot(), updated_accounts.as_slice()), None);
        Self::remove_reloadable_programs_from_cache(
            er_bank,
            cache_context,
            updates
                .iter()
                .map(|(owner_program, program_account, _)| (*owner_program, program_account)),
        );

        updates.len()
    }

    pub(crate) fn refresh_delegated_owner_programs_from_l1(&self, l1_bank: &Bank) {
        let _bank_operation_guard = self.bank_operation_lock.lock().unwrap();
        let er_bank = self.bank();
        let refreshed =
            self.hydrate_delegated_owner_programs_from_l1(l1_bank, &er_bank, "owner refresh");
        if refreshed > 0 {
            self.publish_bank_for_rpc();
            info!("Refreshed {refreshed} delegated owner program(s) from L1");
        }
    }

    /// Handle a new account delegation from L1.
    /// Copies the account data from L1 into the ER bank and adds it to the
    /// delegated accounts set so transactions can write to it.
    pub fn handle_delegation(&self, delegated_account: &Pubkey, account_data: AccountSharedData) {
        self.handle_delegation_inner(delegated_account, account_data, None, None);
    }

    pub fn handle_delegation_with_owner_program(
        &self,
        delegated_account: &Pubkey,
        account_data: AccountSharedData,
        owner_program: Option<Pubkey>,
    ) {
        self.handle_delegation_inner(delegated_account, account_data, owner_program, None);
    }

    // TODO: handle multiple delegations at once to speed things up?
    pub(crate) fn handle_delegation_inner(
        &self,
        delegated_account: &Pubkey,
        account_data: AccountSharedData,
        owner_program: Option<Pubkey>,
        l1_bank: Option<&Bank>,
    ) {
        let _bank_operation_guard = self.bank_operation_lock.lock().unwrap();
        if self._tx_client.lineage_store_v2().is_some() {
            return;
        }
        if let Some(existing) = self
            .er_account_overlay
            .read()
            .unwrap()
            .get(delegated_account)
        {
            let existing_token =
                borsh::from_slice::<northstar_token_bridge::state::ErTokenAccount>(existing.data());
            let incoming_token = borsh::from_slice::<northstar_token_bridge::state::ErTokenAccount>(
                account_data.data(),
            );
            if matches!(
                (existing_token, incoming_token),
                (Ok(existing), Ok(incoming)) if existing.amount > incoming.amount
            ) {
                debug!(
                    "Ignoring stale L1 hydration for unsettled ER token account \
                     {delegated_account}"
                );
                return;
            }
        }
        let bank = self.bank();
        let mut er_account = account_data.clone();
        if let Some(owner_program) = owner_program {
            er_account.set_owner(owner_program);
            if let Some(l1_bank) = l1_bank {
                if let Some(program_account) = l1_bank.get_account(&owner_program) {
                    bank.store_account(&owner_program, &program_account);
                    if program_account.owner() == &bpf_loader_upgradeable::id() {
                        match program_account.state() {
                            Ok(UpgradeableLoaderState::Program {
                                programdata_address,
                            }) => {
                                if let Some(programdata_account) =
                                    l1_bank.get_account(&programdata_address)
                                {
                                    bank.store_account(&programdata_address, &programdata_account);
                                } else {
                                    warn!(
                                        "Cannot hydrate owner program {owner_program}: \
                                         programdata account {programdata_address} not found on L1"
                                    );
                                }
                            }
                            Ok(_) => warn!(
                                "Cannot hydrate owner program {owner_program}: upgradeable-loader \
                                 account is not Program state"
                            ),
                            Err(err) => warn!(
                                "Cannot hydrate owner program {owner_program}: failed to parse \
                                 upgradeable-loader state: {err:?}"
                            ),
                        }
                    }
                    Self::remove_reloadable_programs_from_cache(
                        &bank,
                        "delegation hydration",
                        Some((owner_program, &program_account)),
                    );
                } else {
                    warn!(
                        "Cannot hydrate owner program {owner_program}: program account not found \
                         on L1"
                    );
                }
            }
        }
        bank.store_account(delegated_account, &er_account);
        self.er_account_overlay
            .write()
            .unwrap()
            .insert(*delegated_account, er_account.clone());

        // Add to the delegated accounts set so the tx client allows writes
        self.delegated_accounts
            .write()
            .unwrap()
            .insert(*delegated_account);

        // Mark as touched so the balance isn't zeroed later
        self.touched_accounts
            .write()
            .unwrap()
            .insert(*delegated_account);

        self.persist_unsettled_update(
            &[(*delegated_account, er_account.clone())],
            &[*delegated_account],
            None,
        );
        self.publish_bank_for_rpc();

        info!(
            "Delegated account {} added to ER (owner: {}, lamports: {})",
            delegated_account,
            er_account.owner(),
            er_account.lamports()
        );
    }

    pub fn handle_undelegation_request(
        &self,
        delegated_account: &Pubkey,
        request_pda: Pubkey,
        approved: bool,
    ) {
        let _bank_guard = self.bank_operation_lock.lock().unwrap();
        if !self
            .delegated_accounts
            .read()
            .unwrap()
            .contains(delegated_account)
        {
            warn!("Ignoring undelegation request for non-delegated account {delegated_account}");
            return;
        }
        self.frozen_accounts
            .write()
            .unwrap()
            .insert(*delegated_account);
        let frozen_at = self.bank().slot();
        self.undelegation_requests
            .write()
            .unwrap()
            .entry(*delegated_account)
            .and_modify(|entry| {
                entry.request_pda = request_pda;
                entry.approved = approved;
            })
            .or_insert(PendingUndelegation {
                request_pda,
                frozen_at,
                approved,
            });
        info!(
            "Froze delegated account {delegated_account} at ER slot {frozen_at} for undelegation"
        );
    }

    pub fn has_unapproved_undelegations(&self) -> bool {
        self.undelegation_requests
            .read()
            .unwrap()
            .values()
            .any(|request| !request.approved)
    }

    pub fn ready_undelegation_approvals(&self, last_settled_er_slot: Slot) -> Vec<Pubkey> {
        let changed_accounts = self
            .state_diff_from_l1()
            .accounts
            .into_iter()
            .map(|account| account.pubkey)
            .collect::<HashSet<_>>();
        self.undelegation_requests
            .read()
            .unwrap()
            .iter()
            .filter(|(account, request)| {
                !request.approved
                    && !self.has_pending_token_deposit(account)
                    && (last_settled_er_slot >= request.frozen_at
                        || !changed_accounts.contains(account))
            })
            .map(|(_, request)| request.request_pda)
            .collect()
    }

    pub fn complete_undelegation(&mut self, delegated_account: &Pubkey) {
        let _bank_guard = self.bank_operation_lock.lock().unwrap();
        self.delegated_accounts
            .write()
            .unwrap()
            .remove(delegated_account);
        self.frozen_accounts
            .write()
            .unwrap()
            .remove(delegated_account);
        self.undelegation_requests
            .write()
            .unwrap()
            .remove(delegated_account);
        self.touched_accounts
            .write()
            .unwrap()
            .remove(delegated_account);
        self.er_account_overlay
            .write()
            .unwrap()
            .remove(delegated_account);
        self.initial_account_snapshots.remove(delegated_account);
    }

    fn record_deposit_history(
        &self,
        bank: &Bank,
        depositor: &Pubkey,
        lamports: u64,
        base_balance: u64,
        new_balance: u64,
    ) {
        let payer = Keypair::new();
        let (from, _) = northstar_portal::find_deposit_receipt_pda(
            &self.portal_program_id,
            &self.settings.session_pda,
            depositor,
        );
        let event = northstar_portal::NorthstarTransferEvent {
            version: northstar_portal::NorthstarTransferEvent::VERSION,
            kind: northstar_portal::TransferEventKind::Deposit,
            from,
            to: *depositor,
            lamports,
            pre_balance: base_balance,
            post_balance: new_balance,
            slot: bank.slot(),
            timestamp: bank.clock().unix_timestamp,
        };
        let instruction = Instruction {
            program_id: self.portal_program_id,
            accounts: vec![
                AccountMeta::new_readonly(from, false),
                AccountMeta::new(*depositor, false),
            ],
            data: format!(
                "northstar:deposit:v1:from={from};to={depositor};lamports={lamports};\
                 pre={base_balance};post={new_balance}"
            )
            .into_bytes(),
        };
        let message = VersionedMessage::Legacy(Message::new_with_blockhash(
            &[instruction],
            Some(&payer.pubkey()),
            &bank.last_blockhash(),
        ));
        let Ok(transaction) = VersionedTransaction::try_new(message, &[&payer]) else {
            warn!("Failed to build ER deposit history transaction for {depositor}");
            return;
        };

        let balances = |depositor_balance| {
            transaction
                .message
                .static_account_keys()
                .iter()
                .map(|key| {
                    if key == depositor {
                        depositor_balance
                    } else {
                        bank.get_balance(key)
                    }
                })
                .collect::<Vec<_>>()
        };

        let meta = TransactionStatusMeta {
            status: Ok(()),
            fee: 0,
            pre_balances: balances(base_balance),
            post_balances: balances(new_balance),
            inner_instructions: None,
            log_messages: Some(vec![
                format!("Program {} invoke [1]", self.portal_program_id),
                "Program log: Instruction: NorthstarDeposit".to_string(),
                format!(
                    "Program log: NorthstarTransferEvent kind={} from={from} to={depositor} \
                     lamports={lamports} pre_balance={base_balance} post_balance={new_balance} \
                     slot={} timestamp={}",
                    event.kind.as_str(),
                    event.slot,
                    event.timestamp
                ),
                northstar_portal::transfer_event_data_log(&event),
                format!(
                    "Northstar deposit credited {lamports} lamports from {from} to {depositor}"
                ),
                format!(
                    "Program {} consumed 0 of 0 compute units",
                    self.portal_program_id
                ),
                format!("Program {} success", self.portal_program_id),
            ]),
            pre_token_balances: Some(vec![]),
            post_token_balances: Some(vec![]),
            rewards: Some(vec![]),
            loaded_addresses: LoadedAddresses::default(),
            return_data: None,
            compute_units_consumed: Some(0),
            cost_units: None,
        };

        let _ = self.er_history_store.record_transaction(
            bank,
            VersionedTransactionWithStatusMeta { transaction, meta },
        );
    }

    /// Credit a deposit on the ephemeral bank. Called by NorthStarService
    /// when a FeeDeposited event is detected on L1.
    pub fn credit_deposit(&self, depositor: &Pubkey, lamports: u64) {
        let _bank_operation_guard = self.bank_operation_lock.lock().unwrap();
        if self._tx_client.lineage_store_v2().is_some() {
            return;
        }
        let bank = self.bank();
        let was_delegated = self.delegated_accounts.read().unwrap().contains(depositor);
        let was_touched = self.touched_accounts.read().unwrap().contains(depositor);
        let mut account = if was_delegated || was_touched {
            bank.get_account(depositor).unwrap_or_default()
        } else {
            AccountSharedData::new(0, 0, &solana_sdk_ids::system_program::id())
        };

        // Untouched, non-delegated accounts may exist on the L1 parent, but an ER deposit
        // materializes only the deposited balance, not inherited L1 owner/data/lamports.
        let base_balance = if was_delegated || was_touched {
            account.lamports()
        } else {
            0
        };
        let new_balance = base_balance.saturating_add(lamports);
        account.set_lamports(new_balance);
        // Ensure the account is owned by system program when materializing a new balance.
        if account.owner() == &Pubkey::default() {
            account.set_owner(solana_sdk_ids::system_program::id());
        }
        bank.store_account(depositor, &account);
        let withdrawal_sink = crate::WITHDRAWAL_SINK;
        let mut overlay = self.er_account_overlay.write().unwrap();
        if bank.get_account(&withdrawal_sink).is_none() {
            let sink_account = AccountSharedData::new(
                solana_rent::Rent::default().minimum_balance(0),
                0,
                &solana_sdk_ids::system_program::id(),
            );
            bank.store_account(&withdrawal_sink, &sink_account);
            overlay.insert(withdrawal_sink, sink_account);
        }
        overlay.insert(*depositor, account.clone());
        drop(overlay);
        self.touched_accounts
            .write()
            .unwrap()
            .extend([*depositor, withdrawal_sink]);

        let persisted_accounts = [
            (*depositor, account),
            (
                withdrawal_sink,
                bank.get_account(&withdrawal_sink).unwrap_or_default(),
            ),
        ];
        self.persist_unsettled_update(&persisted_accounts, &[*depositor, withdrawal_sink], None);
        self.record_deposit_history(&bank, depositor, lamports, base_balance, new_balance);
        self.publish_bank_for_rpc();

        info!(
            "Credited {} lamports to {} on ER (base: {}, new balance: {})",
            lamports, depositor, base_balance, new_balance
        );
    }
}

impl Drop for EphemeralRuntime {
    fn drop(&mut self) {
        if !self.rpc_exit.load(Ordering::Relaxed) {
            log::warn!(
                "EphemeralRuntime on {} dropped without explicit shutdown",
                self.rpc_addr
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "checkpoint-continuity-v2")]
    mod continuity_v2;
    #[cfg(feature = "checkpoint-continuity-v2")]
    mod token_settlement_v2;

    use {
        super::*,
        crate::ephemeral_tx_client::TransactionClient,
        base64::{prelude::BASE64_STANDARD, Engine as _},
        northstar_portal::{DelegationRecord, DepositReceipt, NorthstarTransferEvent},
        solana_account::{
            state_traits::StateMutWincode, Account, AccountSharedData, ReadableAccount,
            WritableAccount,
        },
        solana_compute_budget_interface::ComputeBudgetInstruction,
        solana_fee_structure::FeeStructure,
        solana_gossip::contact_info::ContactInfo,
        solana_instruction::Instruction,
        solana_keypair::{Keypair, Signer},
        solana_lattice_hash::lt_hash::LtHash,
        solana_message::{Message, SanitizedMessage},
        solana_net_utils::SocketAddrSpace,
        solana_program_pack::Pack,
        solana_rpc_client::rpc_client::RpcClient,
        solana_rpc_client_types::config::{
            CommitmentConfig, RpcSendTransactionConfig, RpcSimulateTransactionConfig,
        },
        solana_sdk_ids::{bpf_loader, bpf_loader_upgradeable, system_program},
        solana_send_transaction_service::send_transaction_service_stats::SendTransactionServiceStats,
        solana_svm::transaction_processor::ExecutionRecordingConfig,
        solana_system_interface::instruction::transfer,
        solana_transaction::{versioned::VersionedTransaction, Transaction},
        solana_transaction_status::{
            TransactionConfirmationStatus, TransactionWithStatusMeta, UiTransactionEncoding,
        },
        spl_token_interface::state::Mint,
        std::{
            collections::HashSet,
            sync::{atomic::AtomicU64, mpsc},
            time::{Duration, Instant},
        },
    };

    const PORTAL_PROGRAM_ID: Pubkey =
        Pubkey::from_str_const("GikCSCpYUq7QR7esoK6GM4UbJzKgdKNvS5bR1rBYH5E4");

    #[derive(Debug, Clone)]
    struct CountingDropCallback(Arc<AtomicU64>);

    impl DropCallback for CountingDropCallback {
        fn callback(&self, _bank: &Bank) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn clone_box(&self) -> Box<dyn DropCallback + Send + Sync> {
            Box::new(self.clone())
        }
    }

    fn create_test_cluster_info() -> Arc<ClusterInfo> {
        let keypair = Arc::new(Keypair::new());
        let contact_info =
            ContactInfo::new_localhost(&keypair.pubkey(), solana_time_utils::timestamp());
        Arc::new(ClusterInfo::new(
            contact_info,
            keypair,
            SocketAddrSpace::Unspecified,
        ))
    }

    fn find_free_addr() -> SocketAddr {
        crate::ephemeral_runtime::find_free_test_addr()
    }

    #[test]
    fn runtime_addresses_avoid_ephemeral_client_ports() {
        for _ in 0..3 {
            let port = find_free_addr().port();
            assert!((20_000..30_000).contains(&port));
        }
    }

    fn wait_for_rpc_ready(rpc_client: &RpcClient) {
        wait_for("RPC to accept requests", Duration::from_secs(2), || {
            rpc_client.get_latest_blockhash().is_ok()
        });
    }

    fn wait_for(label: &str, timeout: Duration, mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if condition() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(condition(), "timed out waiting for {label}");
    }

    fn create_test_bank() -> Bank {
        create_test_bank_with_rent(solana_rent::Rent::default())
    }

    fn create_test_bank_with_rent(rent: solana_rent::Rent) -> Bank {
        use solana_genesis_config::GenesisConfig;
        let mut genesis_config = GenesisConfig::new(&[], &[]);
        genesis_config.rent = rent;
        let program_data = solana_runtime::loader_utils::load_program_from_file("northstar_portal");
        genesis_config.add_account(
            PORTAL_PROGRAM_ID,
            Account {
                lamports: genesis_config
                    .rent
                    .minimum_balance(program_data.len())
                    .max(1),
                data: program_data,
                owner: bpf_loader::id(),
                executable: true,
                rent_epoch: 0,
            }
            .into(),
        );
        for memo_program_id in [spl_memo_interface::v3::id(), spl_memo_interface::v4::id()] {
            if let Some((pubkey, account)) =
                solana_program_binaries::by_id(&memo_program_id, &genesis_config.rent)
                    .and_then(|mut accounts| accounts.pop())
            {
                genesis_config.add_account(pubkey, account);
            }
        }
        Bank::new_for_tests(&genesis_config)
    }

    fn fund_account(bank: &Bank, pubkey: &Pubkey, lamports: u64) {
        let account = AccountSharedData::new(lamports, 0, &system_program::id());
        bank.store_account(pubkey, &account);
    }

    fn store_deposit_receipt(
        bank: &Bank,
        portal_program_id: &Pubkey,
        session_pda: &Pubkey,
        recipient: &Pubkey,
        balance: u64,
        withdrawn: u64,
    ) {
        let (receipt_pda, bump) = Pubkey::find_program_address(
            &[b"deposit_receipt", session_pda.as_ref(), recipient.as_ref()],
            portal_program_id,
        );
        let receipt = DepositReceipt {
            discriminator: DepositReceipt::DISCRIMINATOR,
            session: *session_pda,
            recipient: *recipient,
            balance,
            withdrawn,
            bump,
        };
        let receipt_data = borsh::to_vec(&receipt).unwrap();
        let mut account = AccountSharedData::new(
            solana_rent::Rent::default()
                .minimum_balance(receipt_data.len())
                .saturating_add(balance),
            receipt_data.len(),
            portal_program_id,
        );
        account.data_as_mut_slice().copy_from_slice(&receipt_data);
        bank.store_account(&receipt_pda, &account);
    }

    fn store_unsettled_deposit_receipt(
        bank: &Bank,
        portal_program_id: &Pubkey,
        session_pda: &Pubkey,
        recipient: &Pubkey,
        escrow_lamports: u64,
    ) {
        store_deposit_receipt(bank, portal_program_id, session_pda, recipient, 0, 0);
        let (receipt_pda, _) = Pubkey::find_program_address(
            &[b"deposit_receipt", session_pda.as_ref(), recipient.as_ref()],
            portal_program_id,
        );
        let mut receipt = bank.get_account(&receipt_pda).unwrap();
        receipt.set_lamports(
            solana_rent::Rent::default()
                .minimum_balance(receipt.data().len())
                .saturating_add(escrow_lamports),
        );
        bank.store_account(&receipt_pda, &receipt);
    }

    fn store_delegation_record(
        bank: &Bank,
        portal_program_id: &Pubkey,
        delegated_account: &Pubkey,
        owner_program: &Pubkey,
        grid_id: u64,
    ) {
        let (record_pubkey, bump) =
            EphemeralRuntime::delegation_record_pda(portal_program_id, delegated_account);
        let record = DelegationRecord {
            discriminator: DelegationRecord::DISCRIMINATOR,
            owner_program: *owner_program,
            grid_id,
            bump,
        };
        let data = borsh::to_vec(&record).unwrap();
        let mut account = AccountSharedData::new(1_000_000, data.len(), portal_program_id);
        account.data_as_mut_slice().copy_from_slice(&data);
        bank.store_account(&record_pubkey, &account);
    }

    fn store_upgradeable_owner_program(
        bank: &Bank,
        owner_program: &Pubkey,
        programdata_address: &Pubkey,
        deployment_slot: Slot,
        program_bytes: &[u8],
    ) {
        let mut program_account = AccountSharedData::new(
            1_000_000,
            UpgradeableLoaderState::size_of_program(),
            &bpf_loader_upgradeable::id(),
        );
        program_account
            .set_state(&UpgradeableLoaderState::Program {
                programdata_address: *programdata_address,
            })
            .unwrap();
        program_account.set_executable(true);
        bank.store_account(owner_program, &program_account);

        let mut programdata_account = AccountSharedData::new(
            1_000_000,
            UpgradeableLoaderState::size_of_programdata(program_bytes.len()),
            &bpf_loader_upgradeable::id(),
        );
        programdata_account
            .set_state(&UpgradeableLoaderState::ProgramData {
                slot: deployment_slot,
                upgrade_authority_address: None,
            })
            .unwrap();
        programdata_account.data_as_mut_slice()
            [UpgradeableLoaderState::size_of_programdata_metadata()..]
            .copy_from_slice(program_bytes);
        bank.store_account(programdata_address, &programdata_account);
    }

    fn er_fee_structure(lamports_per_signature: u64) -> FeeStructure {
        FeeStructure {
            lamports_per_signature,
            lamports_per_write_lock: 0,
            compute_fee_bins: vec![],
        }
    }

    fn sanitized_transfer_message(bank: &Bank, fee_payer: &Pubkey) -> SanitizedMessage {
        let receiver = Pubkey::new_unique();
        let instruction = transfer(fee_payer, &receiver, 1);
        let message =
            Message::new_with_blockhash(&[instruction], Some(fee_payer), &bank.last_blockhash());
        SanitizedMessage::try_from_legacy_message(message, &HashSet::new()).unwrap()
    }

    fn sanitized_priority_fee_message(bank: &Bank, fee_payer: &Pubkey) -> SanitizedMessage {
        let message = Message::new_with_blockhash(
            &[ComputeBudgetInstruction::set_compute_unit_price(1_000_000)],
            Some(fee_payer),
            &bank.last_blockhash(),
        );
        SanitizedMessage::try_from_legacy_message(message, &HashSet::new()).unwrap()
    }

    fn create_runtime() -> (Arc<Bank>, EphemeralRuntime) {
        let parent_bank = Arc::new(create_test_bank());
        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: er_fee_structure(0),
            delegated_accounts: vec![],
        };
        let portal_program_id = Pubkey::new_unique();
        let runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        (parent_bank, runtime)
    }

    fn rpc_client(runtime: &EphemeralRuntime) -> RpcClient {
        RpcClient::new(runtime.rpc_addr())
    }

    fn create_runtime_with_delegated_account(
        lamports: u64,
    ) -> (Pubkey, AccountSharedData, EphemeralRuntime) {
        let parent_bank = Arc::new(create_test_bank());
        let cluster_info = create_test_cluster_info();
        let portal_program_id = Pubkey::new_unique();
        let delegated_account = Pubkey::new_unique();
        let owner_program = system_program::id();

        let mut l1_account = AccountSharedData::new(lamports, 4, &portal_program_id);
        l1_account
            .data_as_mut_slice()
            .copy_from_slice(&[1, 2, 3, 4]);
        parent_bank.store_account(&delegated_account, &l1_account);
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated_account,
            &owner_program,
            0,
        );

        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: er_fee_structure(0),
            delegated_accounts: vec![delegated_account],
        };
        let runtime = EphemeralRuntime::new(
            parent_bank,
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();

        (delegated_account, l1_account, runtime)
    }

    #[test]
    fn test_state_diff_from_l1_ignores_unchanged_delegated_account() {
        let (delegated_account, _l1_account, mut runtime) =
            create_runtime_with_delegated_account(10);

        let diff = runtime.state_diff_from_l1();

        assert!(runtime.delegated_accounts().contains(&delegated_account));
        assert!(diff.accounts.is_empty());
        assert_eq!(diff.lt_hash, LtHash::identity());

        runtime.shutdown();
    }

    #[test]
    fn test_state_diff_from_l1_hashes_delegated_account_delta() {
        let (delegated_account, _l1_account, mut runtime) =
            create_runtime_with_delegated_account(10);

        runtime.credit_deposit(&delegated_account, 5);
        let diff = runtime.state_diff_from_l1();

        assert_eq!(diff.accounts.len(), 1);
        let account_diff = &diff.accounts[0];
        assert_eq!(account_diff.pubkey, delegated_account);
        assert_eq!(account_diff.l1_account.as_ref().unwrap().lamports(), 10);
        assert_eq!(
            account_diff.l1_account.as_ref().unwrap().owner(),
            &system_program::id()
        );
        assert_eq!(account_diff.er_account.lamports(), 15);

        let mut expected_lt_hash = LtHash::identity();
        expected_lt_hash.mix_out(&account_diff.l1_lt_hash);
        expected_lt_hash.mix_in(&account_diff.er_lt_hash);
        assert_eq!(diff.lt_hash, expected_lt_hash);
        assert_ne!(diff.checksum(), LtHash::identity().checksum());

        runtime.shutdown();
    }

    #[test]
    fn test_credit_deposit_does_not_inherit_untouched_l1_account_owner() {
        let parent_bank = create_test_bank();
        let depositor = Pubkey::new_unique();
        let l1_owner = Pubkey::new_unique();
        let l1_account = AccountSharedData::new(1_000_000, 4, &l1_owner);
        parent_bank.store_account(&depositor, &l1_account);
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();

        runtime.credit_deposit(&depositor, 7);
        let er_account = runtime.bank().get_account(&depositor).unwrap();

        assert_eq!(er_account.lamports(), 7);
        assert_eq!(er_account.owner(), &system_program::id());
        assert!(er_account.data().is_empty());

        runtime.shutdown();
    }

    #[test]
    fn test_token_deposit_requires_authenticated_origin() {
        let parent_bank = create_test_bank();
        let bridge_program = Pubkey::new_unique();
        let er_token_account = Pubkey::new_unique();
        let session_bridge = Pubkey::new_unique();
        let state = northstar_token_bridge::state::ErTokenAccount {
            discriminator: northstar_token_bridge::state::ErTokenAccount::DISCRIMINATOR,
            session_bridge: session_bridge.to_bytes(),
            owner: Pubkey::new_unique().to_bytes(),
            mint: Pubkey::new_unique().to_bytes(),
            amount: 0,
            bump: 255,
        };
        let data = borsh::to_vec(&state).unwrap();
        let mut account = AccountSharedData::new(1_000_000, data.len(), &bridge_program);
        account.data_as_mut_slice().copy_from_slice(&data);
        parent_bank.store_account(&er_token_account, &account);
        let (receipt_key, bump) = northstar_token_bridge::find_token_deposit_receipt_pda(
            &bridge_program,
            &session_bridge,
            &er_token_account,
        );
        let receipt = northstar_token_bridge::state::TokenDepositReceipt {
            discriminator: northstar_token_bridge::state::TokenDepositReceipt::DISCRIMINATOR,
            session_bridge: session_bridge.to_bytes(),
            er_token_account: er_token_account.to_bytes(),
            balance: 600_000_000,
            withdrawn: 0,
            bump,
        };
        let receipt_data = borsh::to_vec(&receipt).unwrap();
        let mut receipt_account =
            AccountSharedData::new(1_000_000, receipt_data.len(), &bridge_program);
        receipt_account
            .data_as_mut_slice()
            .copy_from_slice(&receipt_data);
        parent_bank.store_account(&receipt_key, &receipt_account);
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.handle_delegation(&er_token_account, account.clone());

        runtime.active.store(true, Ordering::Relaxed);
        assert!(!runtime.credit_token_deposit(
            &bridge_program,
            &session_bridge,
            &er_token_account,
            600_000_000,
        ));
        let credited = runtime.bank().get_account(&er_token_account).unwrap();
        let credited_state =
            borsh::from_slice::<northstar_token_bridge::state::ErTokenAccount>(credited.data())
                .unwrap();
        assert_eq!(credited_state.amount, 0);
        assert!(runtime.checkpoint_artifact_v1().is_none());
        runtime.handle_undelegation_request(&er_token_account, Pubkey::new_unique(), false);
        assert!(runtime.ready_undelegation_approvals(u64::MAX).is_empty());

        runtime.handle_delegation(&er_token_account, account);
        let rehydrated = runtime.bank().get_account(&er_token_account).unwrap();
        let rehydrated_state =
            borsh::from_slice::<northstar_token_bridge::state::ErTokenAccount>(rehydrated.data())
                .unwrap();
        assert_eq!(rehydrated_state.amount, 0);

        runtime.shutdown();
    }

    #[test]
    fn test_token_withdrawal_settles_from_session_vault_after_er_transfer() {
        let parent_bank = create_test_bank();
        let portal_program = Pubkey::new_unique();
        let bridge_program = Pubkey::new_unique();
        let session = Pubkey::new_unique();
        let session_bridge = Pubkey::new_unique();
        let vault = Pubkey::new_unique();
        let vault_token_account = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let token_program = spl_token_interface::id();
        let er_token_account = Pubkey::new_unique();
        let destination = Pubkey::new_unique();

        let bridge_state = northstar_portal::SessionBridge {
            discriminator: northstar_portal::SessionBridge::DISCRIMINATOR,
            session,
            mint,
            bridge_program,
            vault,
            token_program,
            bump: 255,
        };
        let bridge_data = borsh::to_vec(&bridge_state).unwrap();
        let mut bridge_account =
            AccountSharedData::new(1_000_000, bridge_data.len(), &portal_program);
        bridge_account
            .data_as_mut_slice()
            .copy_from_slice(&bridge_data);
        parent_bank.store_account(&session_bridge, &bridge_account);

        let mut mint_data = vec![0; Mint::LEN];
        Pack::pack(
            Mint {
                mint_authority: None.into(),
                supply: 600_000_000,
                decimals: 6,
                is_initialized: true,
                freeze_authority: None.into(),
            },
            &mut mint_data,
        )
        .unwrap();
        let mut mint_account = AccountSharedData::new(1_000_000, mint_data.len(), &token_program);
        mint_account.data_as_mut_slice().copy_from_slice(&mint_data);
        parent_bank.store_account(&mint, &mint_account);

        let vault_state = northstar_token_bridge::state::TokenVault {
            discriminator: northstar_token_bridge::state::TokenVault::DISCRIMINATOR,
            session_bridge: session_bridge.to_bytes(),
            mint: mint.to_bytes(),
            vault_token_account: vault_token_account.to_bytes(),
            token_program: token_program.to_bytes(),
            deposited: 600_000_000,
            withdrawn: 0,
            bump: 254,
        };
        let vault_data = borsh::to_vec(&vault_state).unwrap();
        let mut vault_account =
            AccountSharedData::new(1_000_000, vault_data.len(), &bridge_program);
        vault_account
            .data_as_mut_slice()
            .copy_from_slice(&vault_data);
        parent_bank.store_account(&vault, &vault_account);
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda: session,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session);
        runtime
            .token_withdrawal_payout_events
            .write()
            .unwrap()
            .push(TokenWithdrawalPayoutEvent {
                bridge_program,
                session_bridge,
                er_token_account,
                l1_destination_token_account: destination,
                amount: 200_000_000,
                decimals: 9,
                signature: solana_signature::Signature::from([7; 64]),
                er_slot: 10,
            });

        assert!(runtime.settlement_token_withdrawals(9).is_empty());
        let settlements = runtime.settlement_token_withdrawals(10);
        assert_eq!(settlements.len(), 1);
        assert_eq!(settlements[0].amount, 200_000_000);
        assert_eq!(settlements[0].withdrawn, 200_000_000);
        assert_eq!(settlements[0].vault, vault);
        assert_eq!(settlements[0].l1_destination_token_account, destination);
        assert_eq!(settlements[0].decimals, 6);

        runtime.shutdown();
    }

    #[test]
    fn test_state_diff_from_l1_hashes_new_er_account() {
        let (_, mut runtime) = create_runtime();
        let depositor = Pubkey::new_unique();

        runtime.credit_deposit(&depositor, 7);
        let diff = runtime.state_diff_from_l1();

        assert_eq!(diff.accounts.len(), 1);
        let account_diff = &diff.accounts[0];
        assert_eq!(account_diff.pubkey, depositor);
        assert!(account_diff.l1_account.is_none());
        assert_eq!(account_diff.l1_lt_hash, LtHash::identity());
        assert_eq!(account_diff.er_account.lamports(), 7);

        runtime.shutdown();
    }

    #[test]
    fn test_credit_deposit_history_uses_active_session_receipt() {
        let (_, mut runtime) = create_runtime();
        let depositor = Pubkey::new_unique();
        let active_session_pda = Pubkey::new_unique();
        assert_ne!(active_session_pda, runtime.settings.session_pda);
        runtime.set_session_pda(active_session_pda);

        runtime.credit_deposit(&depositor, 7);

        let signatures = runtime
            .er_history_store
            .get_signatures_for_address(&depositor, None, None, 10, CommitmentConfig::confirmed())
            .unwrap();
        assert_eq!(signatures.len(), 1);

        let transaction = runtime
            .er_history_store
            .get_transaction(&signatures[0].signature, CommitmentConfig::confirmed())
            .expect("deposit should be retrievable by signature");
        let TransactionWithStatusMeta::Complete(tx) = transaction.tx_with_meta else {
            panic!("deposit transaction should include metadata");
        };
        assert_eq!(tx.meta.status, Ok(()));
        let depositor_index = tx
            .transaction
            .message
            .static_account_keys()
            .iter()
            .position(|key| key == &depositor)
            .expect("deposit transaction should touch depositor");
        assert_eq!(tx.meta.pre_balances[depositor_index], 0);
        assert_eq!(tx.meta.post_balances[depositor_index], 7);
        let logs = tx.meta.log_messages.as_ref().unwrap();
        assert!(logs
            .iter()
            .any(|log| log == "Program log: Instruction: NorthstarDeposit"));
        assert!(logs.iter().any(|log| log.contains("NorthstarTransferEvent")
            && log.contains("kind=deposit")
            && log.contains(&format!("to={depositor}"))
            && log.contains("lamports=7")
            && log.contains("pre_balance=0")
            && log.contains("post_balance=7")));
        let transfer_data = logs
            .iter()
            .find_map(|log| log.strip_prefix(northstar_portal::TRANSFER_EVENT_LOG_PREFIX))
            .expect("deposit should emit a transfer data event log");
        let event_data = BASE64_STANDARD.decode(transfer_data).unwrap();
        let event: NorthstarTransferEvent = borsh::from_slice(&event_data).unwrap();
        let (expected_from, _) = northstar_portal::find_deposit_receipt_pda(
            &runtime.portal_program_id,
            &active_session_pda,
            &depositor,
        );
        assert_eq!(event.version, NorthstarTransferEvent::VERSION);
        assert_eq!(event.kind, northstar_portal::TransferEventKind::Deposit);
        assert_eq!(event.from, expected_from);
        assert_eq!(event.to, depositor);
        assert_eq!(event.lamports, 7);
        assert_eq!(event.pre_balance, 0);
        assert_eq!(event.post_balance, 7);

        runtime.shutdown();
    }

    #[test]
    fn test_er_start_withdrawal_settles_to_source() {
        let parent_bank = create_test_bank();
        let portal_program_id = PORTAL_PROGRAM_ID;
        let session_pda = Pubkey::new_unique();
        let recipient_keypair = Keypair::new();
        let recipient = recipient_keypair.pubkey();
        let deposit_amount = 1_000u64;
        let withdraw_amount = 250u64;
        store_deposit_receipt(
            &parent_bank,
            &portal_program_id,
            &session_pda,
            &recipient,
            deposit_amount,
            0,
        );
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session_pda);
        runtime.activate();
        runtime.credit_deposit(&recipient, deposit_amount);

        let withdrawal_ix = crate::er_withdrawal_instruction(
            &portal_program_id,
            &recipient,
            &recipient,
            withdraw_amount,
        );
        let tx = Transaction::new_signed_with_payer(
            &[withdrawal_ix],
            Some(&recipient),
            &[&recipient_keypair],
            runtime.bank().last_blockhash(),
        );
        let wire_tx = bincode::serialize(&VersionedTransaction::from(tx)).unwrap();
        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![wire_tx],
            &SendTransactionServiceStats::default(),
        );

        assert_eq!(
            runtime.bank().get_balance(&crate::WITHDRAWAL_SINK),
            solana_rent::Rent::default().minimum_balance(0) + withdraw_amount
        );

        let receipt_balances = runtime.settlement_receipt_balances(session_pda);
        assert_eq!(receipt_balances.len(), 1);
        assert_eq!(receipt_balances[0].er_source, recipient);
        assert_eq!(receipt_balances[0].l1_recipient, recipient);
        assert_eq!(
            receipt_balances[0].balance,
            deposit_amount - withdraw_amount
        );
        assert_eq!(receipt_balances[0].withdrawn, withdraw_amount);
        assert_eq!(receipt_balances[0].payout_lamports, withdraw_amount);

        runtime.shutdown();
    }

    #[test]
    fn regression_receipt_settlement_uses_anchor_rent() {
        for lamports_per_byte in [5_080, 6_960, 9_000] {
            let parent_bank = create_test_bank_with_rent(solana_rent::Rent {
                lamports_per_byte,
                ..solana_rent::Rent::default()
            });
            let portal_program_id = PORTAL_PROGRAM_ID;
            let session_pda = Pubkey::new_unique();
            let payer = Keypair::new();
            let source = payer.pubkey();
            let deposit_amount = 10_000_000;
            fund_account(&parent_bank, &source, 1_000_000_000);
            store_unsettled_deposit_receipt(
                &parent_bank,
                &portal_program_id,
                &session_pda,
                &source,
                deposit_amount,
            );
            let (receipt_pda, _) = northstar_portal::find_deposit_receipt_pda(
                &portal_program_id,
                &session_pda,
                &source,
            );
            let mut receipt = parent_bank.get_account(&receipt_pda).unwrap();
            let reserve = parent_bank.get_minimum_balance_for_rent_exemption(receipt.data().len());
            assert_eq!(
                reserve,
                (solana_rent::ACCOUNT_STORAGE_OVERHEAD + receipt.data().len() as u64)
                    * lamports_per_byte
            );
            receipt.set_lamports(reserve + deposit_amount);
            parent_bank.store_account(&receipt_pda, &receipt);
            parent_bank.freeze();

            let settings = EphemeralRollupSettings {
                session_pda,
                grid_id: 0,
                ttl_slots: 100,
                fee_cap: 1_000,
                er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
                delegated_accounts: vec![],
            };
            let mut runtime = EphemeralRuntime::new(
                Arc::new(parent_bank),
                create_test_cluster_info(),
                settings,
                find_free_addr(),
                find_free_addr(),
                find_free_addr(),
                portal_program_id,
                Arc::new(Keypair::new()),
            )
            .unwrap();
            runtime.set_session_pda(session_pda);
            runtime.activate();
            runtime.credit_deposit(&source, deposit_amount);
            let withdrawal = crate::er_withdrawal_instruction(
                &portal_program_id,
                &source,
                &source,
                deposit_amount,
            );
            let transaction = Transaction::new_signed_with_payer(
                &[withdrawal],
                Some(&source),
                &[&payer],
                runtime.bank().last_blockhash(),
            );
            let wire = bincode::serialize(&VersionedTransaction::from(transaction)).unwrap();
            TransactionClient::send_transactions_in_batch(
                &runtime._tx_client,
                vec![wire],
                &SendTransactionServiceStats::default(),
            );
            assert_eq!(runtime.bank().get_balance(&source), 0);
            assert_eq!(runtime.withdrawal_payout_events.read().unwrap().len(), 1);
            let payouts = runtime.settlement_receipt_balances(session_pda);
            runtime.shutdown();
            assert_eq!(
                payouts.len(),
                1,
                "a full withdrawal must retain its payout when bank rent differs from the SDK \
                 default"
            );
            assert_eq!(payouts[0].payout_lamports, deposit_amount);
            assert_eq!(payouts[0].withdrawn, deposit_amount);
        }
    }

    #[test]
    fn test_settlement_waits_for_atomic_withdrawal_snapshot() {
        let parent_bank = create_test_bank();
        let portal_program_id = PORTAL_PROGRAM_ID;
        let session_pda = Pubkey::new_unique();
        let er_source = Pubkey::new_unique();
        let deposit_amount = 1_000u64;
        store_deposit_receipt(
            &parent_bank,
            &portal_program_id,
            &session_pda,
            &er_source,
            deposit_amount,
            0,
        );
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1_000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session_pda);
        runtime.credit_deposit(&er_source, deposit_amount);

        let bank_operation_lock = Arc::clone(&runtime.bank_operation_lock);
        let bank_operation_guard = bank_operation_lock.lock().unwrap();
        runtime
            .withdrawal_payout_events
            .write()
            .unwrap()
            .push(WithdrawalPayoutEvent {
                er_source,
                l1_recipient: er_source,
                lamports: deposit_amount,
                cumulative_withdrawn: deposit_amount,
                signature: solana_signature::Signature::default(),
                er_slot: runtime.bank().slot(),
            });

        let (started_sender, started_receiver) = mpsc::channel();
        let (completed_sender, completed_receiver) = mpsc::channel();
        std::thread::scope(|scope| {
            let task = scope.spawn(|| {
                started_sender.send(()).unwrap();
                completed_sender
                    .send(runtime.settlement_receipt_balances(session_pda))
                    .unwrap();
            });
            started_receiver.recv().unwrap();
            assert!(
                matches!(
                    completed_receiver.recv_timeout(Duration::from_secs(1)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ),
                "settlement must not observe an in-flight withdrawal snapshot"
            );

            runtime.er_account_overlay.write().unwrap().insert(
                er_source,
                AccountSharedData::new(0, 0, &system_program::id()),
            );
            drop(bank_operation_guard);

            let receipt_balances = completed_receiver
                .recv_timeout(Duration::from_secs(1))
                .unwrap();
            task.join().unwrap();
            assert_eq!(receipt_balances.len(), 1);
            assert_eq!(receipt_balances[0].payout_lamports, deposit_amount);
        });

        runtime.shutdown();
    }

    #[test]
    fn test_er_start_withdrawal_settles_against_unsettled_deposit() {
        let parent_bank = create_test_bank();
        let portal_program_id = PORTAL_PROGRAM_ID;
        let session_pda = Pubkey::new_unique();
        let er_source_keypair = Keypair::new();
        let er_source = er_source_keypair.pubkey();
        let l1_recipient = Pubkey::new_unique();
        let deposit_amount = 1_000u64;
        let withdraw_amount = 250u64;
        store_unsettled_deposit_receipt(
            &parent_bank,
            &portal_program_id,
            &session_pda,
            &er_source,
            deposit_amount,
        );
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session_pda);
        runtime.activate();
        runtime.credit_deposit(&er_source, deposit_amount);

        let withdrawal_ix = crate::er_withdrawal_instruction(
            &portal_program_id,
            &er_source,
            &l1_recipient,
            withdraw_amount,
        );
        let tx = Transaction::new_signed_with_payer(
            &[withdrawal_ix],
            Some(&er_source),
            &[&er_source_keypair],
            runtime.bank().last_blockhash(),
        );
        let wire_tx = bincode::serialize(&VersionedTransaction::from(tx)).unwrap();
        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![wire_tx],
            &SendTransactionServiceStats::default(),
        );

        let receipt_balances = runtime.settlement_receipt_balances(session_pda);
        assert_eq!(receipt_balances.len(), 1);
        assert_eq!(receipt_balances[0].er_source, er_source);
        assert_eq!(receipt_balances[0].l1_recipient, l1_recipient);
        assert_eq!(
            receipt_balances[0].balance,
            deposit_amount - withdraw_amount
        );
        assert_eq!(receipt_balances[0].withdrawn, withdraw_amount);
        assert_eq!(receipt_balances[0].payout_lamports, withdraw_amount);
        assert_ne!(er_source, l1_recipient);

        runtime.shutdown();
    }

    #[test]
    fn test_withdrawal_payout_events_are_cleared_when_session_changes() {
        let parent_bank = create_test_bank();
        let portal_program_id = PORTAL_PROGRAM_ID;
        let session_pda = Pubkey::new_unique();
        let next_session_pda = Pubkey::new_unique();
        let er_source_keypair = Keypair::new();
        let er_source = er_source_keypair.pubkey();
        let l1_recipient = Pubkey::new_unique();
        let deposit_amount = 1_000u64;
        let withdraw_amount = 250u64;
        store_deposit_receipt(
            &parent_bank,
            &portal_program_id,
            &session_pda,
            &er_source,
            deposit_amount,
            0,
        );
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session_pda);
        runtime.activate();
        runtime.credit_deposit(&er_source, deposit_amount);

        let withdrawal_ix = crate::er_withdrawal_instruction(
            &portal_program_id,
            &er_source,
            &l1_recipient,
            withdraw_amount,
        );
        let tx = Transaction::new_signed_with_payer(
            &[withdrawal_ix],
            Some(&er_source),
            &[&er_source_keypair],
            runtime.bank().last_blockhash(),
        );
        let wire_tx = bincode::serialize(&VersionedTransaction::from(tx)).unwrap();
        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![wire_tx],
            &SendTransactionServiceStats::default(),
        );

        assert_eq!(runtime.withdrawal_payout_events.read().unwrap().len(), 1);
        runtime.set_session_pda(next_session_pda);
        assert!(runtime.withdrawal_payout_events.read().unwrap().is_empty());

        runtime.shutdown();
    }

    #[test]
    fn test_withdrawal_payout_events_are_cleared_after_deactivate_session_change() {
        let parent_bank = create_test_bank();
        let portal_program_id = PORTAL_PROGRAM_ID;
        let session_pda = Pubkey::new_unique();
        let next_session_pda = Pubkey::new_unique();
        let er_source_keypair = Keypair::new();
        let er_source = er_source_keypair.pubkey();
        let l1_recipient = Pubkey::new_unique();
        let deposit_amount = 1_000u64;
        let withdraw_amount = 250u64;
        store_deposit_receipt(
            &parent_bank,
            &portal_program_id,
            &session_pda,
            &er_source,
            deposit_amount,
            0,
        );
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session_pda);
        runtime.activate();
        runtime.credit_deposit(&er_source, deposit_amount);

        let withdrawal_ix = crate::er_withdrawal_instruction(
            &portal_program_id,
            &er_source,
            &l1_recipient,
            withdraw_amount,
        );
        let tx = Transaction::new_signed_with_payer(
            &[withdrawal_ix],
            Some(&er_source),
            &[&er_source_keypair],
            runtime.bank().last_blockhash(),
        );
        let wire_tx = bincode::serialize(&VersionedTransaction::from(tx)).unwrap();
        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![wire_tx],
            &SendTransactionServiceStats::default(),
        );

        assert_eq!(runtime.withdrawal_payout_events.read().unwrap().len(), 1);
        runtime.deactivate();
        runtime.set_session_pda(next_session_pda);
        assert!(runtime.withdrawal_payout_events.read().unwrap().is_empty());

        runtime.shutdown();
    }

    #[test]
    fn test_settlement_retry_keeps_pending_withdrawal_after_settled_prefix() {
        let parent_bank = create_test_bank();
        let portal_program_id = PORTAL_PROGRAM_ID;
        let session_pda = Pubkey::new_unique();
        let er_source = Pubkey::new_unique();
        let old_recipient = Pubkey::new_unique();
        let pending_recipient = Pubkey::new_unique();
        store_deposit_receipt(
            &parent_bank,
            &portal_program_id,
            &session_pda,
            &er_source,
            20,
            10,
        );
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1_000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session_pda);
        let zero_balance = AccountSharedData::new(0, 0, &system_program::id());
        runtime.bank().store_account(&er_source, &zero_balance);
        runtime
            .er_account_overlay
            .write()
            .unwrap()
            .insert(er_source, zero_balance);
        runtime.withdrawal_payout_events.write().unwrap().extend([
            WithdrawalPayoutEvent {
                er_source,
                l1_recipient: old_recipient,
                lamports: 10,
                cumulative_withdrawn: 10,
                signature: solana_signature::Signature::from([1; 64]),
                er_slot: 1,
            },
            WithdrawalPayoutEvent {
                er_source,
                l1_recipient: pending_recipient,
                lamports: 10,
                cumulative_withdrawn: 20,
                signature: solana_signature::Signature::from([2; 64]),
                er_slot: 2,
            },
        ]);

        let first_attempt = runtime.settlement_receipt_balances(session_pda);
        assert_eq!(first_attempt.len(), 1);
        assert_eq!(first_attempt[0].l1_recipient, pending_recipient);
        assert_eq!(first_attempt[0].withdrawn, 20);
        assert_eq!(first_attempt[0].payout_lamports, 10);
        assert_eq!(
            runtime.settlement_receipt_balances(session_pda),
            first_attempt,
            "rebuilding an expired settlement must preserve the pending payout",
        );

        runtime.shutdown();
    }

    #[test]
    fn test_excess_pending_withdrawals_deactivate_session_without_dropping_payouts() {
        let parent_bank = create_test_bank();
        parent_bank.freeze();
        let portal_program_id = Pubkey::new_unique();
        let session_pda = Pubkey::new_unique();
        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();

        let er_source = Pubkey::new_unique();
        let l1_recipient = Pubkey::new_unique();
        runtime.withdrawal_payout_events.write().unwrap().extend(
            (0..MAX_WITHDRAWAL_PAYOUT_EVENTS + 5).map(|index| WithdrawalPayoutEvent {
                er_source,
                l1_recipient,
                lamports: 1,
                cumulative_withdrawn: index as u64 + 1,
                signature: solana_signature::Signature::default(),
                er_slot: index as Slot,
            }),
        );

        assert!(runtime.settlement_receipt_balances(session_pda).is_empty());
        let events = runtime.withdrawal_payout_events.read().unwrap();
        assert_eq!(events.len(), MAX_WITHDRAWAL_PAYOUT_EVENTS + 5);
        assert!(!runtime.is_active());
        drop(events);

        runtime.shutdown();
    }

    #[test]
    fn test_er_transfer_to_delegated_account_does_not_create_receipt_payout() {
        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();
        let session_pda = Pubkey::new_unique();
        let er_source_keypair = Keypair::new();
        let er_source = er_source_keypair.pubkey();
        let delegated_account = Pubkey::new_unique();
        let deposit_amount = 1_000u64;
        let transfer_amount = 250u64;
        store_deposit_receipt(
            &parent_bank,
            &portal_program_id,
            &session_pda,
            &er_source,
            deposit_amount,
            0,
        );
        let delegated_lamports = solana_rent::Rent::default().minimum_balance(0);
        parent_bank.store_account(
            &delegated_account,
            &AccountSharedData::new(delegated_lamports, 0, &portal_program_id),
        );
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated_account,
            &system_program::id(),
            0,
        );
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![delegated_account],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session_pda);
        runtime.activate();
        runtime.credit_deposit(&er_source, deposit_amount);

        let transfer_ix = transfer(&er_source, &delegated_account, transfer_amount);
        let tx = Transaction::new_signed_with_payer(
            &[transfer_ix],
            Some(&er_source),
            &[&er_source_keypair],
            runtime.bank().last_blockhash(),
        );
        let wire_tx = bincode::serialize(&VersionedTransaction::from(tx)).unwrap();
        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![wire_tx],
            &SendTransactionServiceStats::default(),
        );

        assert!(runtime.settlement_receipt_balances(session_pda).is_empty());

        runtime.shutdown();
    }

    #[test]
    fn test_refunded_delegated_transfer_does_not_wedge_receipt_payout() {
        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();
        let session_pda = Pubkey::new_unique();
        let er_source_keypair = Keypair::new();
        let er_source = er_source_keypair.pubkey();
        let delegated_keypair = Keypair::new();
        let delegated_account = delegated_keypair.pubkey();
        let deposit_amount = 1_000u64;
        let transfer_amount = 250u64;
        let delegated_lamports = solana_rent::Rent::default().minimum_balance(0);
        store_deposit_receipt(
            &parent_bank,
            &portal_program_id,
            &session_pda,
            &er_source,
            deposit_amount,
            0,
        );
        parent_bank.store_account(
            &delegated_account,
            &AccountSharedData::new(delegated_lamports, 0, &portal_program_id),
        );
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated_account,
            &system_program::id(),
            0,
        );
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![delegated_account],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session_pda);
        runtime.activate();
        runtime.credit_deposit(&er_source, deposit_amount);

        let transfer_ix = transfer(&er_source, &delegated_account, transfer_amount);
        let refund_ix = transfer(&delegated_account, &er_source, transfer_amount);
        let tx = Transaction::new_signed_with_payer(
            &[transfer_ix, refund_ix],
            Some(&er_source),
            &[&er_source_keypair, &delegated_keypair],
            runtime.bank().last_blockhash(),
        );
        let wire_tx = bincode::serialize(&VersionedTransaction::from(tx)).unwrap();
        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![wire_tx],
            &SendTransactionServiceStats::default(),
        );

        assert!(runtime.settlement_receipt_balances(session_pda).is_empty());

        runtime.shutdown();
    }

    #[test]
    fn test_delegated_source_transfer_does_not_create_receipt_payout() {
        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();
        let session_pda = Pubkey::new_unique();
        let source_keypair = Keypair::new();
        let source = source_keypair.pubkey();
        let destination = Pubkey::new_unique();
        let source_lamports = 1_000u64;
        let destination_lamports = solana_rent::Rent::default().minimum_balance(0);
        let transfer_amount = 250u64;
        store_deposit_receipt(
            &parent_bank,
            &portal_program_id,
            &session_pda,
            &source,
            source_lamports,
            0,
        );
        parent_bank.store_account(
            &source,
            &AccountSharedData::new(source_lamports, 0, &portal_program_id),
        );
        parent_bank.store_account(
            &destination,
            &AccountSharedData::new(destination_lamports, 0, &portal_program_id),
        );
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &source,
            &system_program::id(),
            0,
        );
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &destination,
            &system_program::id(),
            0,
        );
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![source, destination],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session_pda);
        runtime.activate();

        let transfer_ix = transfer(&source, &destination, transfer_amount);
        let tx = Transaction::new_signed_with_payer(
            &[transfer_ix],
            Some(&source),
            &[&source_keypair],
            runtime.bank().last_blockhash(),
        );
        let wire_tx = bincode::serialize(&VersionedTransaction::from(tx)).unwrap();
        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![wire_tx],
            &SendTransactionServiceStats::default(),
        );

        assert!(runtime.settlement_receipt_balances(session_pda).is_empty());

        runtime.shutdown();
    }

    #[test]
    fn test_er_memo_without_withdrawal_transfer_does_not_create_payout() {
        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();
        let session_pda = Pubkey::new_unique();
        let er_source_keypair = Keypair::new();
        let er_source = er_source_keypair.pubkey();
        let deposit_amount = 1_000u64;
        store_deposit_receipt(
            &parent_bank,
            &portal_program_id,
            &session_pda,
            &er_source,
            deposit_amount,
            0,
        );
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session_pda);
        runtime.activate();
        runtime.credit_deposit(&er_source, deposit_amount);

        let memo_ix = Instruction {
            program_id: spl_memo_interface::v3::id(),
            accounts: vec![],
            data: Pubkey::new_unique().to_string().into_bytes(),
        };
        let tx = Transaction::new_signed_with_payer(
            &[memo_ix],
            Some(&er_source),
            &[&er_source_keypair],
            runtime.bank().last_blockhash(),
        );
        let wire_tx = bincode::serialize(&VersionedTransaction::from(tx)).unwrap();
        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![wire_tx],
            &SendTransactionServiceStats::default(),
        );

        assert!(runtime.settlement_receipt_balances(session_pda).is_empty());

        runtime.shutdown();
    }

    #[test]
    fn test_zero_er_fee_structure_returns_zero_fee() {
        let (_, mut runtime) = create_runtime();
        let bank = runtime.bank();
        let fee_payer = Pubkey::new_unique();
        let message = sanitized_transfer_message(&bank, &fee_payer);

        assert_eq!(bank.last_blockhash_and_lamports_per_signature().1, 0);
        assert_eq!(bank.get_fee_for_message(&message), Some(0));

        runtime.shutdown();
    }

    #[test]
    fn test_reapplying_same_er_fee_structure_does_not_age_blockhashes() {
        let mut bank = create_test_bank();
        bank.register_unique_recent_blockhash_for_test();
        let old_valid_hash = bank.last_blockhash();
        for _ in 0..40 {
            bank.register_unique_recent_blockhash_for_test();
        }
        assert!(bank.is_hash_valid_for_age(&old_valid_hash, solana_clock::MAX_PROCESSING_AGE));

        for _ in 0..120 {
            bank.configure_er(
                &er_fee_structure(0),
                crate::er_recent_blockhash_max_age_for_slot_duration(
                    crate::DEFAULT_ER_SLOT_DURATION,
                ),
            );
        }

        assert!(bank.is_hash_valid_for_age(&old_valid_hash, solana_clock::MAX_PROCESSING_AGE));
    }

    #[test]
    fn test_zero_er_fee_structure_ignores_priority_fee() {
        let (_, mut runtime) = create_runtime();
        let bank = runtime.bank();
        let fee_payer = Pubkey::new_unique();
        let message = sanitized_priority_fee_message(&bank, &fee_payer);

        assert_eq!(bank.last_blockhash_and_lamports_per_signature().1, 0);
        assert_eq!(bank.get_fee_for_message(&message), Some(0));

        runtime.shutdown();
    }

    fn create_runtime_with_fee(lamports_per_signature: u64) -> EphemeralRuntime {
        let parent_bank = Arc::new(create_test_bank());
        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: er_fee_structure(lamports_per_signature),
            delegated_accounts: vec![],
        };
        EphemeralRuntime::new(
            parent_bank,
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap()
    }

    #[test]
    fn test_nonzero_er_fee_structure_is_preserved() {
        let lamports_per_signature = 5_000;
        let mut runtime = create_runtime_with_fee(lamports_per_signature);
        let bank = runtime.bank();
        let fee_payer = Pubkey::new_unique();
        let message = sanitized_transfer_message(&bank, &fee_payer);

        assert_eq!(
            bank.last_blockhash_and_lamports_per_signature().1,
            lamports_per_signature
        );
        assert_eq!(
            bank.get_fee_for_message(&message),
            Some(lamports_per_signature)
        );

        runtime.shutdown();
    }

    #[test]
    fn test_nonzero_er_fee_structure_survives_slot_advancement() {
        let lamports_per_signature = 5_000;
        let mut runtime = create_runtime_with_fee(lamports_per_signature);
        let initial_slot = runtime.bank().slot();
        runtime.activate();
        wait_for("slot advancement", Duration::from_secs(2), || {
            runtime.bank().slot() > initial_slot
        });
        let bank = runtime.bank();
        let fee_payer = Pubkey::new_unique();
        let message = sanitized_transfer_message(&bank, &fee_payer);

        assert_eq!(
            bank.last_blockhash_and_lamports_per_signature().1,
            lamports_per_signature
        );
        assert_eq!(
            bank.get_fee_for_message(&message),
            Some(lamports_per_signature)
        );

        runtime.shutdown();
    }

    #[test]
    fn test_rpc_get_latest_blockhash() {
        agave_logger::setup();
        let (_, mut runtime) = create_runtime();
        let rpc_client = rpc_client(&runtime);

        wait_for_rpc_ready(&rpc_client);

        let blockhash = rpc_client.get_latest_blockhash().unwrap();
        assert_ne!(blockhash, solana_hash::Hash::default());

        runtime.shutdown();
    }

    #[test]
    fn test_rpc_account_reads() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let funded_pubkey = Pubkey::new_unique();
        let initial_balance = 10_000_000_000u64;
        fund_account(&parent_bank, &funded_pubkey, initial_balance);
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        let rpc_client = rpc_client(&runtime);

        wait_for_rpc_ready(&rpc_client);

        let balance = rpc_client.get_balance(&funded_pubkey).unwrap();
        assert_eq!(balance, initial_balance);

        runtime.shutdown();
    }

    #[test]
    fn test_send_transaction() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let sender_keypair = Keypair::new();
        let sender_pubkey = sender_keypair.pubkey();
        let receiver_pubkey = Pubkey::new_unique();
        let sender_initial = 100_000_000_000u64;
        let transfer_amount = 10_000_000_000u64;
        fund_account(&parent_bank, &sender_pubkey, sender_initial);
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        let rpc_client = rpc_client(&runtime);

        // Wait for the slot advancer to advance past the initial slots
        wait_for_rpc_ready(&rpc_client);

        // Refresh blockhash using processed commitment (heaviest slot) before sending transaction
        let blockhash = rpc_client
            .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
            .unwrap()
            .0;
        let instruction = transfer(&sender_pubkey, &receiver_pubkey, transfer_amount);
        let tx = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&sender_pubkey),
            &[&sender_keypair],
            blockhash,
        );

        let config = RpcSendTransactionConfig {
            skip_preflight: true,
            ..Default::default()
        };
        rpc_client
            .send_transaction_with_config(&tx, config)
            .unwrap();

        // Wait for transaction to be processed (longer sleep for slower slot advancement)
        wait_for_rpc_ready(&rpc_client);

        // Use processed commitment to read from the working bank, not the root
        let receiver_balance = rpc_client
            .get_balance_with_commitment(&receiver_pubkey, CommitmentConfig::processed())
            .unwrap()
            .value;
        assert_eq!(receiver_balance, transfer_amount);

        runtime.shutdown();
    }

    #[test]
    fn test_send_transaction_rejects_untouched_l1_fee_payer() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let sender_keypair = Keypair::new();
        let sender_pubkey = sender_keypair.pubkey();
        let delegated_pubkey = Pubkey::new_unique();
        let receiver_pubkey = Pubkey::new_unique();
        let portal_program_id = Pubkey::new_unique();
        fund_account(&parent_bank, &sender_pubkey, 100_000_000_000);
        parent_bank.store_account(
            &delegated_pubkey,
            &AccountSharedData::new(1_000_000, 0, &portal_program_id),
        );
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated_pubkey,
            &system_program::id(),
            0,
        );
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![delegated_pubkey],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        let rpc_client = rpc_client(&runtime);

        wait_for_rpc_ready(&rpc_client);

        let blockhash = rpc_client
            .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
            .unwrap()
            .0;
        let tx = Transaction::new_signed_with_payer(
            &[transfer(&sender_pubkey, &receiver_pubkey, 1_000_000)],
            Some(&sender_pubkey),
            &[&sender_keypair],
            blockhash,
        );

        let err = rpc_client
            .send_transaction_with_config(
                &tx,
                RpcSendTransactionConfig {
                    skip_preflight: true,
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("non-delegated"),
            "unexpected untouched L1 fee payer error: {err}"
        );

        runtime.shutdown();
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    #[test]
    fn regression_checkpoint_lineage_survives_l1_delegation_materialization() {
        continuity_v2::assert_late_delegation_checkpoint_continuity();
    }

    #[test]
    fn regression_valid_l1_delegation_remains_writable_after_restart() {
        for skip_preflight in [true, false] {
            for (recovery, should_admit) in [
                ("startup", true),
                ("reanchor", true),
                ("reset", true),
                ("reanchor", false),
                ("reset", false),
            ] {
                let parent_bank = create_test_bank();
                let portal_program_id = PORTAL_PROGRAM_ID;
                let session_pda = Pubkey::new_unique();
                let fee_payer = Keypair::new();
                let destination = Pubkey::new_unique();
                let initial_balance = 100_000_000;
                let transfer_amount = 1_000_000;
                parent_bank.store_account(
                    &fee_payer.pubkey(),
                    &AccountSharedData::new(initial_balance, 0, &portal_program_id),
                );
                store_delegation_record(
                    &parent_bank,
                    &portal_program_id,
                    &fee_payer.pubkey(),
                    &system_program::id(),
                    u64::from(recovery != "startup" && should_admit),
                );
                parent_bank.freeze();
                let settings = EphemeralRollupSettings {
                    session_pda,
                    grid_id: 0,
                    ttl_slots: 100,
                    fee_cap: 1_000,
                    er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
                    delegated_accounts: vec![],
                };
                let mut runtime = EphemeralRuntime::new(
                    Arc::new(parent_bank),
                    create_test_cluster_info(),
                    settings,
                    find_free_addr(),
                    find_free_addr(),
                    find_free_addr(),
                    portal_program_id,
                    Arc::new(Keypair::new()),
                )
                .unwrap();
                runtime.set_session_pda(session_pda);
                runtime.activate();
                if recovery != "startup" {
                    let next_parent = Bank::new_from_parent(
                        runtime.l1_anchor_bank.clone(),
                        SlotLeader::default(),
                        runtime.l1_anchor_bank.slot() + 1,
                    );
                    store_delegation_record(
                        &next_parent,
                        &portal_program_id,
                        &fee_payer.pubkey(),
                        &system_program::id(),
                        u64::from(!should_admit),
                    );
                    next_parent.freeze();
                    if recovery == "reanchor" {
                        runtime.reanchor_to_l1_parent(Arc::new(next_parent));
                    } else {
                        runtime.reset_to_new_parent(Arc::new(next_parent));
                    }
                }
                let rpc = rpc_client(&runtime);
                wait_for_rpc_ready(&rpc);
                let transaction = Transaction::new_signed_with_payer(
                    &[transfer(&fee_payer.pubkey(), &destination, transfer_amount)],
                    Some(&fee_payer.pubkey()),
                    &[&fee_payer],
                    runtime.bank().last_blockhash(),
                );
                let result = rpc.send_transaction_with_config(
                    &transaction,
                    RpcSendTransactionConfig {
                        skip_preflight,
                        ..Default::default()
                    },
                );
                let bank = runtime.bank();
                let destination_balance = bank.get_balance(&destination);
                let er_owner = bank
                    .get_account(&fee_payer.pubkey())
                    .unwrap()
                    .owner()
                    .to_owned();
                let l1_account = runtime
                    .l1_anchor_bank
                    .get_account(&fee_payer.pubkey())
                    .unwrap();
                runtime.shutdown();
                if should_admit {
                    assert!(
                        result.is_ok(),
                        "a valid existing L1 delegation must admit a fee-payer write after \
                         {recovery}: {result:?}"
                    );
                    assert_eq!(destination_balance, transfer_amount);
                    assert_eq!(er_owner, system_program::id());
                } else {
                    assert!(
                        result.is_err(),
                        "changed L1 binding must be rejected after {recovery}"
                    );
                    assert_eq!(destination_balance, 0);
                    assert_eq!(er_owner, portal_program_id);
                }
                assert_eq!(l1_account.owner(), &portal_program_id);
                assert_eq!(l1_account.lamports(), initial_balance);
            }
        }
    }

    #[test]
    fn regression_recovery_hydrates_delegated_owner_programs() {
        for upgradeable in [false, true] {
            for restored in [false, true] {
                let parent = create_test_bank();
                let portal = PORTAL_PROGRAM_ID;
                let session = Pubkey::new_unique();
                let fee_payer = Keypair::new();
                let delegated = Keypair::new();
                let owner = if upgradeable {
                    Pubkey::new_unique()
                } else {
                    spl_memo_interface::v3::id()
                };
                if upgradeable {
                    let program = parent.get_account(&spl_memo_interface::v3::id()).unwrap();
                    store_upgradeable_owner_program(
                        &parent,
                        &owner,
                        &Pubkey::new_unique(),
                        0,
                        program.data(),
                    );
                }
                parent.store_account(
                    &delegated.pubkey(),
                    &AccountSharedData::new(2_000_000, 4, &portal),
                );
                store_delegation_record(&parent, &portal, &delegated.pubkey(), &owner, 0);
                parent.freeze();
                let settings = EphemeralRollupSettings {
                    session_pda: session,
                    grid_id: 0,
                    ttl_slots: 100,
                    fee_cap: 1_000,
                    er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
                    delegated_accounts: vec![],
                };
                let mut runtime = EphemeralRuntime::new(
                    Arc::new(parent),
                    create_test_cluster_info(),
                    settings,
                    find_free_addr(),
                    find_free_addr(),
                    find_free_addr(),
                    portal,
                    Arc::new(Keypair::new()),
                )
                .unwrap();
                runtime.set_session_pda(session);
                runtime.activate();
                runtime.credit_deposit(&fee_payer.pubkey(), 100_000_000);
                if restored {
                    let mut account = AccountSharedData::new(3_000_000, 4, &owner);
                    account.set_data_from_slice(&[7; 4]);
                    runtime.restore_unsettled_state(RecoveredUnsettledState {
                        accounts: vec![(delegated.pubkey(), account)],
                        touched_accounts: vec![delegated.pubkey()],
                        payout_events: vec![],
                        token_payout_events: vec![],
                        processed_signatures: vec![],
                    });
                }
                let rpc = rpc_client(&runtime);
                wait_for_rpc_ready(&rpc);
                let instruction = solana_instruction::Instruction {
                    program_id: owner,
                    accounts: vec![solana_instruction::AccountMeta::new(
                        delegated.pubkey(),
                        true,
                    )],
                    data: b"delegation recovery".to_vec(),
                };
                let transaction = Transaction::new_signed_with_payer(
                    &[instruction],
                    Some(&fee_payer.pubkey()),
                    &[&fee_payer, &delegated],
                    runtime.bank().last_blockhash(),
                );
                let result = rpc.send_transaction_with_config(
                    &transaction,
                    RpcSendTransactionConfig {
                        skip_preflight: false,
                        ..Default::default()
                    },
                );
                let er_account = runtime.bank().get_account(&delegated.pubkey()).unwrap();
                let l1_account = runtime
                    .l1_anchor_bank
                    .get_account(&delegated.pubkey())
                    .unwrap();
                let status = result
                    .as_ref()
                    .ok()
                    .and_then(|signature| runtime.er_history_store.get_signature_status(signature));
                let binding_recovered = runtime
                    .delegated_accounts
                    .read()
                    .unwrap()
                    .contains(&delegated.pubkey());
                runtime.shutdown();
                assert!(
                    result.is_ok(),
                    "owner program must load during recovery, upgradeable={upgradeable}: \
                     {result:?}"
                );
                assert!(
                    status.is_some_and(|status| status.err.is_none()),
                    "recovered owner program transaction must execute successfully"
                );
                assert_eq!(er_account.owner(), &owner);
                assert!(
                    binding_recovered,
                    "restored ER data must retain its L1 delegation binding"
                );
                assert_eq!(er_account.data(), &if restored { [7; 4] } else { [0; 4] });
                assert_eq!(
                    er_account.lamports(),
                    if restored { 3_000_000 } else { 2_000_000 }
                );
                assert_eq!(l1_account.owner(), &portal);
            }
        }
    }

    #[test]
    fn test_send_transaction_rejects_non_delegated_l1_writes() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let sender_keypair = Keypair::new();
        let sender_pubkey = sender_keypair.pubkey();
        let delegated_pubkey = Pubkey::new_unique();
        let non_delegated_receiver = Pubkey::new_unique();
        let portal_program_id = Pubkey::new_unique();
        fund_account(&parent_bank, &sender_pubkey, 100_000_000_000);
        parent_bank.store_account(
            &delegated_pubkey,
            &AccountSharedData::new(1_000_000, 0, &portal_program_id),
        );
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated_pubkey,
            &system_program::id(),
            0,
        );
        fund_account(&parent_bank, &non_delegated_receiver, 1_000_000);
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![delegated_pubkey],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        let rpc_client = rpc_client(&runtime);

        wait_for_rpc_ready(&rpc_client);

        let blockhash = rpc_client
            .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
            .unwrap()
            .0;
        let tx = Transaction::new_signed_with_payer(
            &[transfer(&sender_pubkey, &non_delegated_receiver, 1_000_000)],
            Some(&sender_pubkey),
            &[&sender_keypair],
            blockhash,
        );

        let err = rpc_client
            .send_transaction_with_config(
                &tx,
                RpcSendTransactionConfig {
                    skip_preflight: true,
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("non-delegated"),
            "unexpected non-delegated write error: {err}"
        );

        runtime.shutdown();
    }

    #[test]
    fn test_send_transaction_result_is_immediately_visible_at_processed_commitment() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let sender_keypair = Keypair::new();
        let sender_pubkey = sender_keypair.pubkey();
        let receiver_pubkey = Pubkey::new_unique();
        let sender_initial = 100_000_000_000u64;
        let transfer_amount = 10_000_000_000u64;
        fund_account(&parent_bank, &sender_pubkey, sender_initial);
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        let rpc_client = rpc_client(&runtime);

        wait_for_rpc_ready(&rpc_client);

        let blockhash = rpc_client
            .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
            .unwrap()
            .0;
        let instruction = transfer(&sender_pubkey, &receiver_pubkey, transfer_amount);
        let tx = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&sender_pubkey),
            &[&sender_keypair],
            blockhash,
        );

        rpc_client
            .send_transaction_with_config(
                &tx,
                RpcSendTransactionConfig {
                    skip_preflight: true,
                    ..Default::default()
                },
            )
            .unwrap();

        let receiver_balance = rpc_client
            .get_balance_with_commitment(&receiver_pubkey, CommitmentConfig::processed())
            .unwrap()
            .value;
        assert_eq!(
            receiver_balance, transfer_amount,
            "processed RPC should observe transaction writes after sendTransaction returns"
        );

        runtime.shutdown();
    }

    #[test]
    fn test_send_transaction_preflight_processed_after_processed_write() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let sender_keypair = Keypair::new();
        let sender_pubkey = sender_keypair.pubkey();
        let first_receiver = Pubkey::new_unique();
        let second_receiver = Pubkey::new_unique();
        fund_account(&parent_bank, &sender_pubkey, 100_000_000_000);
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        let rpc_client = rpc_client(&runtime);

        wait_for_rpc_ready(&rpc_client);

        let first_blockhash = rpc_client
            .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
            .unwrap()
            .0;
        let first_tx = Transaction::new_signed_with_payer(
            &[transfer(&sender_pubkey, &first_receiver, 1_000_000)],
            Some(&sender_pubkey),
            &[&sender_keypair],
            first_blockhash,
        );
        rpc_client
            .send_transaction_with_config(
                &first_tx,
                RpcSendTransactionConfig {
                    skip_preflight: true,
                    ..Default::default()
                },
            )
            .unwrap();

        let second_blockhash = rpc_client
            .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
            .unwrap()
            .0;
        let second_tx = Transaction::new_signed_with_payer(
            &[transfer(&sender_pubkey, &second_receiver, 1_000_000)],
            Some(&sender_pubkey),
            &[&sender_keypair],
            second_blockhash,
        );
        rpc_client
            .send_transaction_with_config(
                &second_tx,
                RpcSendTransactionConfig {
                    skip_preflight: false,
                    preflight_commitment: Some(CommitmentConfig::processed().commitment),
                    ..Default::default()
                },
            )
            .unwrap();

        runtime.shutdown();
    }

    #[test]
    fn test_simulate_transaction_processed_after_processed_write() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let sender_keypair = Keypair::new();
        let sender_pubkey = sender_keypair.pubkey();
        let first_receiver = Pubkey::new_unique();
        let simulated_receiver = Pubkey::new_unique();
        fund_account(&parent_bank, &sender_pubkey, 100_000_000_000);
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        let rpc_client = rpc_client(&runtime);

        wait_for_rpc_ready(&rpc_client);

        let first_blockhash = rpc_client
            .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
            .unwrap()
            .0;
        let first_tx = Transaction::new_signed_with_payer(
            &[transfer(&sender_pubkey, &first_receiver, 1_000_000)],
            Some(&sender_pubkey),
            &[&sender_keypair],
            first_blockhash,
        );
        rpc_client
            .send_transaction_with_config(
                &first_tx,
                RpcSendTransactionConfig {
                    skip_preflight: true,
                    ..Default::default()
                },
            )
            .unwrap();

        let simulate_blockhash = rpc_client
            .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
            .unwrap()
            .0;
        let simulated_tx = Transaction::new_signed_with_payer(
            &[transfer(&sender_pubkey, &simulated_receiver, 1_000_000)],
            Some(&sender_pubkey),
            &[&sender_keypair],
            simulate_blockhash,
        );
        let simulation = rpc_client
            .simulate_transaction_with_config(
                &simulated_tx,
                RpcSimulateTransactionConfig {
                    commitment: Some(CommitmentConfig::processed()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(simulation.value.err, None);

        runtime.shutdown();
    }

    #[test]
    fn test_concurrent_system_transfers_keep_builtin_available() {
        let parent_bank = create_test_bank();
        let sender = Keypair::new();
        parent_bank.freeze();

        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        runtime.credit_deposit(&sender.pubkey(), 100_000_000_000);
        let rpc_client = rpc_client(&runtime);
        wait_for_rpc_ready(&rpc_client);

        for round in 0..10 {
            let blockhash = rpc_client
                .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
                .unwrap()
                .0;
            let transactions = (0..20)
                .map(|index| {
                    Transaction::new_signed_with_payer(
                        &[transfer(
                            &sender.pubkey(),
                            &sender.pubkey(),
                            round * 20 + index + 1,
                        )],
                        Some(&sender.pubkey()),
                        &[&sender],
                        blockhash,
                    )
                })
                .collect::<Vec<_>>();
            let barrier = Arc::new(std::sync::Barrier::new(transactions.len()));
            let handles = transactions
                .into_iter()
                .map(|transaction| {
                    let rpc_addr = runtime.rpc_addr();
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        let rpc_client = RpcClient::new(rpc_addr);
                        barrier.wait();
                        rpc_client
                            .send_transaction_with_config(
                                &transaction,
                                RpcSendTransactionConfig {
                                    skip_preflight: false,
                                    preflight_commitment: Some(
                                        CommitmentConfig::processed().commitment,
                                    ),
                                    ..Default::default()
                                },
                            )
                            .map_err(|err| err.to_string())
                    })
                })
                .collect::<Vec<_>>();
            let results = handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>();
            let send_errors = results
                .iter()
                .filter_map(|result| result.as_ref().err().cloned())
                .collect::<Vec<_>>();
            assert!(
                send_errors.is_empty(),
                "round {round}: concurrent System Program preflight failed: {send_errors:?}"
            );

            let signatures = results.into_iter().map(Result::unwrap).collect::<Vec<_>>();
            wait_for(
                "concurrent transfer statuses",
                Duration::from_secs(2),
                || {
                    rpc_client
                        .get_signature_statuses(&signatures)
                        .is_ok_and(|response| response.value.iter().all(Option::is_some))
                },
            );
            let transaction_errors = rpc_client
                .get_signature_statuses(&signatures)
                .unwrap()
                .value
                .into_iter()
                .filter_map(|status| status.and_then(|status| status.err))
                .collect::<Vec<_>>();
            assert!(
                transaction_errors.is_empty(),
                "round {round}: concurrent System Program execution failed: {transaction_errors:?}"
            );
        }
        runtime.shutdown();
    }

    #[test]
    fn test_history_observer_receives_executed_transaction_before_slot_freeze() {
        struct Capture {
            transactions: std::sync::mpsc::Sender<(
                u64,
                u32,
                solana_signature::Signature,
                TransactionStatusMeta,
            )>,
            slots: std::sync::mpsc::Sender<(u64, u64)>,
        }
        impl solana_rpc::er_history::ErHistoryObserver for Capture {
            fn transaction_recorded(
                &self,
                bank: &Bank,
                record: &VersionedTransactionWithStatusMeta,
                index: u32,
            ) {
                self.transactions
                    .send((
                        bank.slot(),
                        index,
                        record.transaction.signatures[0],
                        record.meta.clone(),
                    ))
                    .unwrap();
            }
            fn slot_finalized(&self, bank: &Bank, count: u64) {
                self.slots.send((bank.slot(), count)).unwrap();
            }
        }
        let (_, mut runtime) = create_runtime();
        let (transactions, received) = std::sync::mpsc::channel();
        let (slots, frozen) = std::sync::mpsc::channel();
        runtime.set_history_observer(Arc::new(Capture {
            transactions,
            slots,
        }));
        runtime.activate();
        let payer = Keypair::new();
        runtime.credit_deposit(&payer.pubkey(), 100_000_000);
        let (_, _, _, deposit_meta) = received.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(deposit_meta
            .log_messages
            .unwrap()
            .iter()
            .any(|line| line.contains("NorthstarDeposit")));
        let rpc = rpc_client(&runtime);
        wait_for_rpc_ready(&rpc);
        let transaction = Transaction::new_signed_with_payer(
            &[transfer(&payer.pubkey(), &Pubkey::new_unique(), 1_000_000)],
            Some(&payer.pubkey()),
            &[&payer],
            runtime.bank().last_blockhash(),
        );
        let signature = rpc
            .send_transaction_with_config(
                &transaction,
                RpcSendTransactionConfig {
                    skip_preflight: true,
                    ..RpcSendTransactionConfig::default()
                },
            )
            .unwrap();
        let (slot, index, observed_signature, meta) =
            received.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(observed_signature, signature);
        assert!(meta.status.is_ok());
        assert!(meta
            .log_messages
            .unwrap()
            .iter()
            .any(|line| line.ends_with("success")));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (frozen_slot, count) = frozen
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap();
            if frozen_slot == slot {
                assert_eq!(count, u64::from(index) + 1);
                break;
            }
        }
        runtime.shutdown();
    }

    #[test]
    fn test_er_history_get_transaction_and_signature_status_after_reset() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let sender_keypair = Keypair::new();
        let sender_pubkey = sender_keypair.pubkey();
        let receiver_pubkey = Pubkey::new_unique();
        let sender_initial = 100_000_000_000u64;
        let transfer_amount = 10_000_000_000u64;
        fund_account(&parent_bank, &sender_pubkey, sender_initial);
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        let rpc_client = rpc_client(&runtime);

        wait_for_rpc_ready(&rpc_client);

        let blockhash = rpc_client
            .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
            .unwrap()
            .0;
        let instruction = transfer(&sender_pubkey, &receiver_pubkey, transfer_amount);
        let tx = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&sender_pubkey),
            &[&sender_keypair],
            blockhash,
        );

        let config = RpcSendTransactionConfig {
            skip_preflight: true,
            ..Default::default()
        };
        let signature = rpc_client
            .send_transaction_with_config(&tx, config)
            .unwrap();

        let confirmed_tx = {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match rpc_client.get_transaction(&signature, UiTransactionEncoding::Json) {
                    Ok(tx) => break tx,
                    Err(err) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                        drop(err);
                    }
                    Err(err) => panic!("timed out waiting for transaction history: {err}"),
                }
            }
        };
        assert_eq!(confirmed_tx.transaction_index, Some(0));
        let confirmed_meta = confirmed_tx
            .transaction
            .meta
            .as_ref()
            .expect("transaction meta should be present");
        assert!(confirmed_meta.err.is_none());
        assert!(
            matches!(
                confirmed_meta.log_messages.as_ref(),
                solana_transaction_status::option_serializer::OptionSerializer::Some(logs)
                    if !logs.is_empty()
            ),
            "ER transaction history should preserve Solana log messages"
        );

        let new_parent = Bank::new_from_parent(parent_bank, SlotLeader::default(), 1);
        new_parent.freeze();
        runtime.reset_to_new_parent(Arc::new(new_parent));

        let confirmed_tx_after_reset = rpc_client
            .get_transaction(&signature, UiTransactionEncoding::Json)
            .unwrap();
        assert_eq!(confirmed_tx_after_reset.slot, confirmed_tx.slot);

        let statuses = rpc_client
            .get_signature_statuses_with_history(&[signature])
            .unwrap()
            .value;
        let status = statuses
            .into_iter()
            .next()
            .flatten()
            .expect("history status should be available after reset");
        assert_eq!(
            status.confirmation_status,
            Some(TransactionConfirmationStatus::Finalized)
        );
        assert!(status.err.is_none());

        runtime.shutdown();
    }

    #[test]
    fn test_transactions_rejected_when_inactive() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let sender_keypair = Keypair::new();
        let sender_pubkey = sender_keypair.pubkey();
        let receiver_pubkey = Pubkey::new_unique();
        let sender_initial = 100_000_000_000u64;
        let transfer_amount = 10_000_000_000u64;
        fund_account(&parent_bank, &sender_pubkey, sender_initial);
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        // Do NOT call runtime.activate() — runtime stays inactive
        assert!(!runtime.is_active());
        let rpc_client = rpc_client(&runtime);

        wait_for_rpc_ready(&rpc_client);

        // RPC reads should still work when inactive
        let blockhash = rpc_client
            .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
            .unwrap()
            .0;
        assert_ne!(blockhash, solana_hash::Hash::default());

        // Send a transaction — inactive ER RPC must reject it.
        let instruction = transfer(&sender_pubkey, &receiver_pubkey, transfer_amount);
        let tx = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&sender_pubkey),
            &[&sender_keypair],
            blockhash,
        );

        // sendTransaction RPC must survive preflight even while runtime is inactive,
        // but it must reject the user instead of accepting and silently dropping.
        let err = rpc_client
            .send_transaction_with_config(&tx, RpcSendTransactionConfig::default())
            .unwrap_err();
        assert!(
            err.to_string().contains("Ephemeral rollup is not active"),
            "unexpected inactive sendTransaction error: {err}"
        );

        wait_for_rpc_ready(&rpc_client);

        // Receiver should have 0 balance — transaction was rejected
        let receiver_balance = rpc_client
            .get_balance_with_commitment(&receiver_pubkey, CommitmentConfig::processed())
            .unwrap()
            .value;
        assert_eq!(
            receiver_balance, 0,
            "Transaction should be rejected when runtime is inactive"
        );

        runtime.shutdown();
    }

    #[test]
    fn test_reset_to_new_parent_retires_old_bank_forks_async() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            delegated_accounts: vec![],
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();

        std::thread::sleep(Duration::from_millis(200));
        runtime.deactivate();
        runtime.set_bank_forks_reaper_paused(true);

        let old_er_tip = runtime.bank().slot();
        let new_parent = Arc::new(Bank::new_from_parent(parent_bank, SlotLeader::default(), 1));
        let expected_er_root_slot =
            EphemeralRuntime::er_slot_for(new_parent.as_ref()).max(old_er_tip.saturating_add(1));
        let expected_er_slot = expected_er_root_slot.saturating_add(1);
        runtime.reset_to_new_parent(new_parent);

        assert_eq!(
            runtime.bank().slot(),
            expected_er_slot,
            "reset should publish fresh ER bank immediately"
        );
        assert_eq!(
            runtime.retired_bank_forks_pending(),
            1,
            "old ER forks should be queued for async reaping"
        );

        runtime.set_bank_forks_reaper_paused(false);
        for _ in 0..50 {
            if runtime.retired_bank_forks_pending() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(runtime.retired_bank_forks_pending(), 0);

        runtime.shutdown();
    }

    #[test]
    fn test_reset_to_new_parent_purges_old_er_slots() {
        agave_logger::setup();

        let parent_bank = Arc::new(create_test_bank());
        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            delegated_accounts: vec![],
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();

        let depositor = Pubkey::new_unique();
        for _ in 0..4 {
            runtime.credit_deposit(&depositor, 1);
        }
        runtime.deactivate();

        let old_er_slots: Vec<_> = runtime
            .bank()
            .parents_inclusive()
            .into_iter()
            .map(|bank| (bank.slot(), bank.bank_id()))
            .filter(|(slot, _)| *slot >= (1u64 << 40))
            .collect();
        assert!(!old_er_slots.is_empty());
        assert!(old_er_slots.iter().any(|(slot, bank_id)| {
            !parent_bank
                .rc
                .accounts
                .accounts_db
                .get_pubkey_account_for_slot(*slot, *bank_id)
                .is_empty()
        }));

        let new_parent = Arc::new(Bank::new_from_parent(
            parent_bank.clone(),
            SlotLeader::default(),
            1,
        ));
        runtime.reset_to_new_parent(new_parent);
        for _ in 0..50 {
            if runtime.retired_bank_forks_pending() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(runtime.retired_bank_forks_pending(), 0);

        for (slot, bank_id) in old_er_slots {
            assert!(
                parent_bank
                    .rc
                    .accounts
                    .accounts_db
                    .get_pubkey_account_for_slot(slot, bank_id)
                    .is_empty(),
                "old ER slot {slot} should be purged during async retirement"
            );
        }

        runtime.shutdown();
    }

    #[test]
    fn test_reanchor_picks_up_fresh_l1_readonly_state() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let readonly_account = Pubkey::new_unique();
        fund_account(&parent_bank, &readonly_account, 1_000_000);
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();

        let new_parent = Bank::new_from_parent(parent_bank, SlotLeader::default(), 1);
        fund_account(&new_parent, &readonly_account, 2_000_000);
        new_parent.freeze();
        runtime.reanchor_to_l1_parent(Arc::new(new_parent));

        assert_eq!(runtime.bank().get_balance(&readonly_account), 2_000_000);
        runtime.shutdown();
    }

    #[test]
    fn test_reanchor_publishes_only_frozen_rpc_root() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let session_pda = Pubkey::new_unique();
        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.active.store(true, Ordering::Relaxed);

        let bank_forks = runtime.bank_forks.clone();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *REANCHOR_AFTER_BANK_FORKS_REPLACE_HOOK.lock().unwrap() = Some((
            session_pda,
            Box::new(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }),
        ));

        let new_parent = Bank::new_from_parent(parent_bank, SlotLeader::default(), 1);
        new_parent.freeze();
        let handle = std::thread::spawn(move || {
            runtime.reanchor_to_l1_parent(Arc::new(new_parent));
            runtime
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("reanchor hook should run after BankForks replacement");
        let root_was_frozen = bank_forks.read().unwrap().root_bank().is_frozen();
        release_tx.send(()).unwrap();
        let mut runtime = handle.join().unwrap();
        *REANCHOR_AFTER_BANK_FORKS_REPLACE_HOOK.lock().unwrap() = None;

        assert!(
            root_was_frozen,
            "RPC fallback root must be frozen during reanchor so preflight simulation cannot panic"
        );
        runtime.shutdown();
    }

    #[test]
    fn test_reanchor_preserves_an_inflight_confirmed_account_read() {
        let (parent, mut runtime) = create_runtime();
        runtime.active.store(true, Ordering::Relaxed);
        let wallet = Pubkey::new_unique();
        runtime.credit_deposit(&wallet, 655_240);
        let snapshot = runtime
            .optimistically_confirmed_bank
            .read()
            .unwrap()
            .bank
            .clone();
        assert_eq!(snapshot.get_balance(&wallet), 655_240);
        let unclaimed_tip = Arc::downgrade(&runtime.bank());
        let new_parent = Bank::new_from_parent(parent, SlotLeader::default(), 1);
        new_parent.freeze();
        runtime.reanchor_to_l1_parent(Arc::new(new_parent));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while unclaimed_tip.strong_count() != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "retired fork was not released"
            );
            std::thread::yield_now();
        }
        assert_eq!(runtime.bank().get_balance(&wallet), 655_240);
        assert_eq!(
            snapshot.get_balance(&wallet),
            655_240,
            "an in-flight RPC read lost its frozen snapshot"
        );
        let id = snapshot.bank_id();
        let db = snapshot.rc.accounts.accounts_db.clone();
        drop(snapshot);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while db.accounts_cache.contains(id) {
            assert!(
                std::time::Instant::now() < deadline,
                "released snapshot cache was not reclaimed"
            );
            std::thread::yield_now();
        }
        runtime.shutdown();
    }

    #[test]
    fn test_reanchor_continues_er_block_height() {
        let (l1, mut runtime) = create_runtime();
        runtime.active.store(true, Ordering::Relaxed);
        let rpc = rpc_client(&runtime);
        wait_for_rpc_ready(&rpc);
        for _ in 0..4 {
            runtime.bank().register_unique_recent_blockhash_for_test();
            runtime.publish_bank_for_rpc();
        }
        let confirmed = CommitmentConfig::confirmed();
        let (original_hash, expiry) = rpc.get_latest_blockhash_with_commitment(confirmed).unwrap();
        let height = rpc.get_block_height_with_commitment(confirmed).unwrap();
        let previous = runtime
            .optimistically_confirmed_bank
            .read()
            .unwrap()
            .bank
            .clone();
        let l1_child = Arc::new(Bank::new_from_parent(l1, SlotLeader::default(), 1));
        let l1_height = l1_child.block_height();
        assert!(previous.block_height() > l1_height);
        runtime.reanchor_to_l1_parent(l1_child.clone());
        let published = runtime
            .optimistically_confirmed_bank
            .read()
            .unwrap()
            .bank
            .clone();
        for bank in [published, runtime.bank()] {
            assert!(bank.slot() > previous.slot());
            assert_eq!(
                bank.block_height(),
                previous.block_height() + (bank.slot() - previous.slot()),
                "reanchor must advance height on the ER timeline"
            );
        }
        let after = rpc.get_block_height_with_commitment(confirmed).unwrap();
        assert!(height < after && after < expiry);
        assert!(rpc.is_blockhash_valid(&original_hash, confirmed).unwrap());
        assert_eq!(l1_child.block_height(), l1_height);
        runtime.shutdown();
    }

    #[test]
    fn test_reanchor_preserves_er_recent_blockhashes() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        // Exercise the active reanchor path without starting SlotAdvancer; this keeps
        // the regression deterministic and avoids waiting for an advancer sleep.
        runtime.active.store(true, Ordering::Relaxed);

        let er_bank_before = runtime.bank();
        er_bank_before.register_unique_recent_blockhash_for_test();
        let er_blockhash = er_bank_before.last_blockhash();
        assert!(
            er_bank_before.is_hash_valid_for_age(&er_blockhash, solana_clock::MAX_PROCESSING_AGE)
        );

        let new_parent = Bank::new_from_parent(parent_bank, SlotLeader::default(), 1);
        new_parent.freeze();
        runtime.reanchor_to_l1_parent(Arc::new(new_parent));

        assert!(
            runtime
                .bank()
                .is_hash_valid_for_age(&er_blockhash, solana_clock::MAX_PROCESSING_AGE),
            "ER blockhash minted before L1 reanchor must remain usable after reanchor"
        );
        runtime.shutdown();
    }

    #[test]
    fn test_reset_to_new_parent_publishes_only_frozen_rpc_root() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let session_pda = Pubkey::new_unique();
        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();

        let bank_forks = runtime.bank_forks.clone();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *RESET_AFTER_BANK_FORKS_REPLACE_HOOK.lock().unwrap() = Some((
            session_pda,
            Box::new(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }),
        ));

        let new_parent = Bank::new_from_parent(parent_bank, SlotLeader::default(), 1);
        new_parent.freeze();
        let handle = std::thread::spawn(move || {
            runtime.reset_to_new_parent(Arc::new(new_parent));
            runtime
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("reset hook should run after BankForks replacement");
        let root_was_frozen = bank_forks.read().unwrap().root_bank().is_frozen();
        release_tx.send(()).unwrap();
        let mut runtime = handle.join().unwrap();
        *RESET_AFTER_BANK_FORKS_REPLACE_HOOK.lock().unwrap() = None;
        runtime.shutdown();

        assert!(
            root_was_frozen,
            "RPC fallback root must be frozen during reset so preflight simulation cannot panic"
        );
    }

    #[test]
    fn test_reset_respects_persisted_checkpoint_slot_floor() {
        let parent = create_test_bank();
        parent.freeze();
        let parent = Arc::new(parent);
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent.clone(),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        let floor = runtime.bank_forks.read().unwrap().working_bank().slot() + 10_000;
        runtime.reset_to_new_parent_with_slot_floor(parent, floor);
        let root = runtime.bank_forks.read().unwrap().root();
        runtime.shutdown();
        assert!(
            root > floor,
            "restart must advance beyond persisted checkpoints"
        );
    }

    #[test]
    fn test_reset_to_new_parent_preserves_er_recent_blockhashes() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();

        let er_bank_before = runtime.bank();
        er_bank_before.register_unique_recent_blockhash_for_test();
        let er_blockhash = er_bank_before.last_blockhash();
        assert!(
            er_bank_before.is_hash_valid_for_age(&er_blockhash, solana_clock::MAX_PROCESSING_AGE)
        );

        let new_parent = Bank::new_from_parent(parent_bank, SlotLeader::default(), 1);
        new_parent.freeze();
        runtime.reset_to_new_parent(Arc::new(new_parent));

        assert!(
            runtime
                .bank()
                .is_hash_valid_for_age(&er_blockhash, solana_clock::MAX_PROCESSING_AGE),
            "ER blockhash minted before L1 reset must remain usable after reset"
        );
        runtime.shutdown();
    }

    #[test]
    fn test_reanchor_does_not_replay_er_transaction() {
        let parent_bank = create_test_bank();
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);
        let source = Keypair::new();
        let recipient = Pubkey::new_unique();
        let session_pda = Pubkey::new_unique();
        let settings = EphemeralRollupSettings {
            session_pda,
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            create_test_cluster_info(),
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.set_session_pda(session_pda);
        runtime.activate();
        runtime.credit_deposit(&source.pubkey(), 2_000_000);
        runtime.advancer_exit.store(true, Ordering::Relaxed);
        runtime.slot_advancer.take().unwrap().join();

        let transaction = Transaction::new_signed_with_payer(
            &[solana_system_interface::instruction::transfer(
                &source.pubkey(),
                &recipient,
                1_000_000,
            )],
            Some(&source.pubkey()),
            &[&source],
            runtime.bank().last_blockhash(),
        );
        let signature = transaction.signatures[0];
        let wire = bincode::serialize(&VersionedTransaction::from(transaction)).unwrap();
        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![wire.clone()],
            &SendTransactionServiceStats::default(),
        );
        assert_eq!(runtime.bank().get_balance(&recipient), 1_000_000);
        let history = runtime.er_history_store.clone();
        let included = history
            .get_transaction(&signature, CommitmentConfig::confirmed())
            .unwrap();
        assert!(history
            .get_transaction(&signature, CommitmentConfig::finalized())
            .is_none());

        let new_parent = Bank::new_from_parent(parent_bank, SlotLeader::default(), 1);
        new_parent.freeze();
        runtime.reanchor_to_l1_parent(Arc::new(new_parent));
        let finalized = history
            .get_transaction(&signature, CommitmentConfig::finalized())
            .expect("reanchor must not orphan the committed working-slot receipt");
        assert_eq!(finalized.slot, included.slot);
        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![wire],
            &SendTransactionServiceStats::default(),
        );

        assert_eq!(runtime.bank().get_balance(&recipient), 1_000_000);
        runtime.shutdown();
    }

    #[test]
    fn test_reanchor_preserves_er_touched_overlay() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let depositor = Pubkey::new_unique();
        fund_account(&parent_bank, &depositor, 1_000_000);
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        runtime.credit_deposit(&depositor, 50_000);
        assert_eq!(runtime.bank().get_balance(&depositor), 50_000);

        let new_parent = Bank::new_from_parent(parent_bank, SlotLeader::default(), 1);
        fund_account(&new_parent, &depositor, 9_000_000);
        new_parent.freeze();
        runtime.reanchor_to_l1_parent(Arc::new(new_parent));

        assert_eq!(
            runtime.bank().get_balance(&depositor),
            50_000,
            "ER overlay must win over later L1 base state for touched accounts"
        );
        runtime.shutdown();
    }

    #[test]
    fn test_reanchor_preserves_delegated_overlay_owner_remap() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();
        let delegated_account = Pubkey::new_unique();
        let owner_program = Pubkey::new_unique();
        let grid_id = 42;
        let portal_owned_account = AccountSharedData::new(1_000_000, 8, &portal_program_id);
        parent_bank.store_account(&delegated_account, &portal_owned_account);
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated_account,
            &owner_program,
            grid_id,
        );
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![delegated_account],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        assert_eq!(
            runtime
                .bank()
                .get_account(&delegated_account)
                .unwrap()
                .owner(),
            &owner_program
        );

        let new_parent = Bank::new_from_parent(parent_bank, SlotLeader::default(), 1);
        new_parent.freeze();
        runtime.reanchor_to_l1_parent(Arc::new(new_parent));

        assert_eq!(
            runtime
                .bank()
                .get_account(&delegated_account)
                .unwrap()
                .owner(),
            &owner_program,
            "delegated account should keep ER owner remap; L1 base remains portal-owned"
        );
        runtime.shutdown();
    }

    #[test]
    fn test_reset_to_new_parent_picks_up_fresh_l1_state() {
        agave_logger::setup();

        // Create initial L1 bank with account A
        let parent_bank = create_test_bank();
        let account_a = Pubkey::new_unique();
        fund_account(&parent_bank, &account_a, 10_000_000_000);
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        // Create runtime from initial bank (inactive)
        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();

        // Verify account A visible on ER
        assert_eq!(runtime.bank().get_balance(&account_a), 10_000_000_000);

        // Create a new L1 bank with account B (simulates L1 advancing)
        let new_parent = Bank::new_from_parent(parent_bank, SlotLeader::default(), 1);
        let account_b = Pubkey::new_unique();
        fund_account(&new_parent, &account_b, 20_000_000_000);
        new_parent.freeze();
        let new_parent = Arc::new(new_parent);

        // Reset to new parent
        runtime.reset_to_new_parent(new_parent);
        runtime.activate();

        // Account B (created after startup) should now be visible
        assert_eq!(runtime.bank().get_balance(&account_b), 20_000_000_000);

        // Account A should still be visible (inherited from L1 chain)
        assert_eq!(runtime.bank().get_balance(&account_a), 10_000_000_000);

        // Session state should be cleared
        assert!(runtime.delegated_accounts().is_empty());

        runtime.shutdown();
    }

    #[test]
    fn test_reset_rebinds_program_cache_fork_graph() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();

        let new_parent = Bank::new_from_parent(parent_bank, SlotLeader::default(), 1);
        let sender_keypair = Keypair::new();
        let sender_pubkey = sender_keypair.pubkey();
        let receiver_pubkey = Pubkey::new_unique();
        fund_account(&new_parent, &sender_pubkey, 10_000_000_000);
        new_parent.freeze();

        // Mirrors real session activation path:
        // NorthStarService::activate_session -> EphemeralRuntime::reset_to_new_parent.
        runtime.reset_to_new_parent(Arc::new(new_parent));

        // Stop slot advancer so the assertion below is single-threaded.
        runtime
            .advancer_exit
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(advancer) = runtime.slot_advancer.take() {
            advancer.join();
        }
        runtime
            .active
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let blockhash = runtime.bank().last_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &[transfer(&sender_pubkey, &receiver_pubkey, 1_000_000)],
            Some(&sender_pubkey),
            &[&sender_keypair],
            blockhash,
        );
        let wire_tx = bincode::serialize(
            &solana_transaction::versioned::VersionedTransaction::from(tx),
        )
        .unwrap();

        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![wire_tx],
            &solana_send_transaction_service::send_transaction_service_stats::SendTransactionServiceStats::default(),
        );

        assert_eq!(runtime.bank().get_balance(&receiver_pubkey), 1_000_000);

        runtime.shutdown();
    }

    #[test]
    fn test_er_banks_do_not_inherit_l1_drop_callback() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let dropped = Arc::new(AtomicU64::new(0));
        parent_bank.set_callback(Some(Box::new(CountingDropCallback(dropped.clone()))));
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            delegated_accounts: vec![],
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();

        std::thread::sleep(Duration::from_millis(150));
        let new_parent = Arc::new(Bank::new_from_parent(parent_bank, SlotLeader::default(), 1));
        runtime.reset_to_new_parent(new_parent);
        runtime.shutdown();

        assert_eq!(
            dropped.load(Ordering::Relaxed),
            0,
            "ER banks should not forward drops into the L1 callback queue"
        );
    }

    #[test]
    fn test_publish_bank_for_rpc_keeps_parent_chain_shallow() {
        agave_logger::setup();

        let (_, mut runtime) = create_runtime();
        runtime.activate();

        let depositor = Pubkey::new_unique();
        for _ in 0..64 {
            runtime.credit_deposit(&depositor, 1);
        }

        let working_bank = runtime.bank();
        assert!(
            working_bank.parents().len() <= 2,
            "ER working bank parent chain grew too deep: {}",
            working_bank.parents().len()
        );

        runtime.shutdown();
    }

    #[test]
    fn test_isolation_from_l1() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let sender_pubkey = Pubkey::new_unique();
        let receiver_pubkey = Pubkey::new_unique();
        let sender_initial = 100_000_000_000u64;
        let transfer_amount = 10_000_000_000u64;
        fund_account(&parent_bank, &sender_pubkey, sender_initial);
        parent_bank.freeze();
        let parent_bank = Arc::new(parent_bank);

        let sender_before = parent_bank.get_balance(&sender_pubkey);
        let receiver_before = parent_bank.get_balance(&receiver_pubkey);

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            parent_bank.clone(),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();

        let ephemeral_bank = runtime.bank();
        let blockhash = ephemeral_bank.last_blockhash();
        let instruction = transfer(&sender_pubkey, &receiver_pubkey, transfer_amount);
        let message = Message::new_with_blockhash(&[instruction], Some(&sender_pubkey), &blockhash);
        let tx = Transaction::new_unsigned(message);

        let batch = ephemeral_bank.prepare_batch_for_tests(vec![tx]);
        let mut timings = solana_svm_timings::ExecuteTimings::default();
        let _ = ephemeral_bank.load_execute_and_commit_transactions(
            &batch,
            ExecutionRecordingConfig::default(),
            &mut timings,
            None,
        );

        assert!(ephemeral_bank.get_balance(&sender_pubkey) <= sender_initial - transfer_amount);
        assert_eq!(
            ephemeral_bank.get_balance(&receiver_pubkey),
            transfer_amount
        );

        assert_eq!(parent_bank.get_balance(&sender_pubkey), sender_before);
        assert_eq!(parent_bank.get_balance(&receiver_pubkey), receiver_before);

        runtime.shutdown();
    }

    #[test]
    fn test_blockhash_changes_over_time() {
        agave_logger::setup();
        let (_, mut runtime) = create_runtime();
        let rpc_client = rpc_client(&runtime);

        // With "finalized" commitment (default), blockhash comes from the root bank.
        // Instead, we verify the blockhash is valid (non-default).
        let hash = rpc_client.get_latest_blockhash().unwrap();
        assert_ne!(
            hash,
            solana_hash::Hash::default(),
            "Blockhash should be valid"
        );

        runtime.shutdown();
    }

    #[test]
    fn test_transactions_work_after_blockhash_refresh() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let sender_keypair = Keypair::new();
        let sender_pubkey = sender_keypair.pubkey();
        let receiver_pubkey = Pubkey::new_unique();
        let sender_initial = 100_000_000_000u64;
        let transfer_amount = 10_000_000_000u64;
        fund_account(&parent_bank, &sender_pubkey, sender_initial);
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        let rpc_client = rpc_client(&runtime);

        // Wait for the slot advancer to advance past the initial slots
        wait_for_rpc_ready(&rpc_client);

        // Refresh blockhash using processed commitment (heaviest slot) before sending transaction
        let blockhash = rpc_client
            .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
            .unwrap()
            .0;
        let instruction = transfer(&sender_pubkey, &receiver_pubkey, transfer_amount);
        let tx = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&sender_pubkey),
            &[&sender_keypair],
            blockhash,
        );

        let config = RpcSendTransactionConfig {
            skip_preflight: true,
            ..Default::default()
        };
        rpc_client
            .send_transaction_with_config(&tx, config)
            .unwrap();

        // Wait for transaction to be processed (longer sleep for slower slot advancement)
        wait_for_rpc_ready(&rpc_client);

        // Use processed commitment to read from the working bank, not the root
        let receiver_balance = rpc_client
            .get_balance_with_commitment(&receiver_pubkey, CommitmentConfig::processed())
            .unwrap()
            .value;
        assert_eq!(receiver_balance, transfer_amount);

        runtime.shutdown();
    }

    #[test]
    fn test_old_blockhash_eventually_rejected() {
        agave_logger::setup();
        let (_, mut runtime) = create_runtime();
        let rpc_client = rpc_client(&runtime);

        let old_blockhash = rpc_client.get_latest_blockhash().unwrap();

        let result = rpc_client.send_transaction(&Transaction::new_unsigned(
            Message::new_with_blockhash(&[], None, &old_blockhash),
        ));

        assert!(result.is_err(), "Old blockhash should be rejected");

        runtime.shutdown();
    }

    #[test]
    fn test_transactions_during_slot_transition() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let sender_keypair = Keypair::new();
        let sender_pubkey = sender_keypair.pubkey();
        let receiver_pubkey = Pubkey::new_unique();
        let sender_initial = 1_000_000_000_000u64;
        fund_account(&parent_bank, &sender_pubkey, sender_initial);
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };
        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            Pubkey::new_unique(),
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();
        let rpc_client = rpc_client(&runtime);

        wait_for_rpc_ready(&rpc_client);

        let mut results = Vec::new();
        for _ in 0..100 {
            let blockhash = rpc_client.get_latest_blockhash().unwrap();
            let instruction = transfer(&sender_pubkey, &receiver_pubkey, 1_000_000u64);
            let tx = Transaction::new_signed_with_payer(
                &[instruction],
                Some(&sender_pubkey),
                &[&sender_keypair],
                blockhash,
            );

            let config = RpcSendTransactionConfig {
                skip_preflight: true,
                ..Default::default()
            };
            results.push(rpc_client.send_transaction_with_config(&tx, config));
        }

        let successes = results.iter().filter(|r| r.is_ok()).count();
        assert!(
            successes > 50,
            "Most transactions should succeed during slot transitions, got {}",
            successes
        );

        runtime.shutdown();
    }

    #[test]
    fn test_handle_delegation_preserves_owner_data_executable_over_rpc_commitments() {
        agave_logger::setup();

        let parent_bank = Arc::new(create_test_bank());
        let portal_program_id = Pubkey::new_unique();
        let delegated_pubkey = Pubkey::new_unique();

        let l1_pre_delegate = AccountSharedData::new(1_000_000, 0, &system_program::id());
        parent_bank.store_account(&delegated_pubkey, &l1_pre_delegate);
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };

        let mut runtime = EphemeralRuntime::new(
            parent_bank,
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();

        runtime.activate();

        let initial_er_slot = runtime.bank().slot();
        let start = std::time::Instant::now();
        while runtime.bank().slot() == initial_er_slot {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "ER slot advancer did not move past initial slot"
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        let mut delegated_l1_snapshot = AccountSharedData::new(1_000_000, 4, &portal_program_id);
        delegated_l1_snapshot
            .data_as_mut_slice()
            .copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        delegated_l1_snapshot.set_executable(true);

        runtime.handle_delegation(&delegated_pubkey, delegated_l1_snapshot.clone());

        let rpc_client = rpc_client(&runtime);
        let rpc_account = rpc_client
            .get_account_with_commitment(&delegated_pubkey, CommitmentConfig::finalized())
            .unwrap()
            .value
            .expect("delegated account should be visible over finalized RPC");

        assert_eq!(
            rpc_account.owner(),
            delegated_l1_snapshot.owner(),
            "ER RPC should expose delegated owner from L1 snapshot"
        );
        assert_eq!(
            rpc_account.data(),
            delegated_l1_snapshot.data(),
            "ER RPC should expose delegated data from L1 snapshot"
        );
        assert_eq!(
            rpc_account.executable(),
            delegated_l1_snapshot.executable(),
            "ER RPC should expose delegated executable flag from L1 snapshot"
        );

        runtime.shutdown();
    }

    #[test]
    fn test_handle_delegation_with_owner_program_remaps_er_owner() {
        agave_logger::setup();

        let parent_bank = Arc::new(create_test_bank());
        let portal_program_id = Pubkey::new_unique();
        let owner_program = Pubkey::new_unique();
        let delegated_pubkey = Pubkey::new_unique();

        let mut delegated_l1_snapshot = AccountSharedData::new(1_000_000, 4, &portal_program_id);
        delegated_l1_snapshot
            .data_as_mut_slice()
            .copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        delegated_l1_snapshot.set_executable(true);
        parent_bank.store_account(&delegated_pubkey, &delegated_l1_snapshot);
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![],
        };

        let mut runtime = EphemeralRuntime::new(
            parent_bank,
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();
        runtime.activate();

        runtime.handle_delegation_with_owner_program(
            &delegated_pubkey,
            delegated_l1_snapshot.clone(),
            Some(owner_program),
        );

        let er_account = runtime
            .bank()
            .get_account(&delegated_pubkey)
            .expect("delegated account should be visible in ER");
        assert_eq!(er_account.owner(), &owner_program);
        assert_eq!(er_account.data(), delegated_l1_snapshot.data());
        assert_eq!(er_account.executable(), delegated_l1_snapshot.executable());
        assert!(runtime.delegated_accounts().contains(&delegated_pubkey));

        runtime.shutdown();
    }

    #[test]
    fn test_handle_delegation_from_l1_hydrates_upgradeable_owner_program() {
        agave_logger::setup();

        let (parent_bank, mut runtime) = create_runtime();
        runtime.activate();

        let l1_bank = Bank::new_from_parent(
            parent_bank.clone(),
            SlotLeader::default(),
            parent_bank.slot().saturating_add(1),
        );
        let portal_program_id = runtime.portal_program_id;
        let owner_program = Pubkey::new_unique();
        let programdata_address = Pubkey::new_unique();
        let delegated_pubkey = Pubkey::new_unique();
        let program_bytes = [0xAA, 0xBB, 0xCC, 0xDD];

        let mut delegated_l1_snapshot = AccountSharedData::new(1_000_000, 4, &portal_program_id);
        delegated_l1_snapshot
            .data_as_mut_slice()
            .copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        l1_bank.store_account(&delegated_pubkey, &delegated_l1_snapshot);
        store_upgradeable_owner_program(
            &l1_bank,
            &owner_program,
            &programdata_address,
            l1_bank.slot(),
            &program_bytes,
        );

        let program_account = l1_bank.get_account(&owner_program).unwrap();
        let programdata_account = l1_bank.get_account(&programdata_address).unwrap();

        assert!(runtime.bank().get_account(&owner_program).is_none());
        assert!(runtime.bank().get_account(&programdata_address).is_none());

        runtime.handle_delegation_inner(
            &delegated_pubkey,
            delegated_l1_snapshot.clone(),
            Some(owner_program),
            Some(&l1_bank),
        );

        let er_program_account = runtime
            .bank()
            .get_account(&owner_program)
            .expect("owner program should be hydrated into ER");
        assert_eq!(er_program_account.owner(), &bpf_loader_upgradeable::id());
        assert_eq!(er_program_account.data(), program_account.data());

        let er_programdata_account = runtime
            .bank()
            .get_account(&programdata_address)
            .expect("programdata should be hydrated into ER");
        assert_eq!(er_programdata_account.data(), programdata_account.data());

        let er_delegated_account = runtime
            .bank()
            .get_account(&delegated_pubkey)
            .expect("delegated account should be visible in ER");
        assert_eq!(er_delegated_account.owner(), &owner_program);

        runtime.shutdown();
    }

    #[test]
    fn test_reset_to_new_parent_skips_historical_delegation_scan_on_hot_path() {
        agave_logger::setup();

        let (parent_bank, mut runtime) = create_runtime();
        runtime.activate();

        let l1_bank = Bank::new_from_parent(
            parent_bank.clone(),
            SlotLeader::default(),
            parent_bank.slot().saturating_add(1),
        );
        let portal_program_id = runtime.portal_program_id;
        let owner_program = Pubkey::new_unique();
        let programdata_address = Pubkey::new_unique();
        let delegated_pubkey = Pubkey::new_unique();
        let mut delegated_l1_snapshot = AccountSharedData::new(1_000_000, 4, &portal_program_id);
        delegated_l1_snapshot
            .data_as_mut_slice()
            .copy_from_slice(&[0x10, 0x20, 0x30, 0x40]);
        l1_bank.store_account(&delegated_pubkey, &delegated_l1_snapshot);
        store_delegation_record(
            &l1_bank,
            &portal_program_id,
            &delegated_pubkey,
            &owner_program,
            0,
        );
        store_upgradeable_owner_program(
            &l1_bank,
            &owner_program,
            &programdata_address,
            l1_bank.slot(),
            &[0xCA, 0xFE, 0xBA, 0xBE],
        );

        runtime.reset_to_new_parent(Arc::new(l1_bank));

        assert!(
            !runtime.delegated_accounts().contains(&delegated_pubkey),
            "hotfix: reset must not scan historical L1 DelegationRecord accounts"
        );
        assert!(runtime
            .initial_account_snapshot(&delegated_pubkey)
            .is_none());

        runtime.shutdown();
    }

    #[test]
    fn test_reanchor_to_l1_parent_keeps_delegated_owner_program_executable() {
        agave_logger::setup();

        let (parent_bank, mut runtime) = create_runtime();
        runtime.activate();

        let program_bytes = std::fs::read("../programs/bpf_loader/test_elfs/out/noop_aligned.so")
            .expect("noop ELF should exist");
        let l1_bank = Arc::new(Bank::new_from_parent(
            parent_bank.clone(),
            SlotLeader::default(),
            parent_bank.slot().saturating_add(1),
        ));
        let portal_program_id = runtime.portal_program_id;
        let owner_program = Pubkey::new_unique();
        let programdata_address = Pubkey::new_unique();
        let delegated_pubkey = Pubkey::new_unique();
        let delegated_l1_snapshot = AccountSharedData::new(1_000_000, 4, &portal_program_id);
        l1_bank.store_account(&delegated_pubkey, &delegated_l1_snapshot);
        store_delegation_record(
            &l1_bank,
            &portal_program_id,
            &delegated_pubkey,
            &owner_program,
            0,
        );
        store_upgradeable_owner_program(
            &l1_bank,
            &owner_program,
            &programdata_address,
            l1_bank.slot(),
            &program_bytes,
        );
        runtime.handle_delegation_inner(
            &delegated_pubkey,
            delegated_l1_snapshot,
            Some(owner_program),
            Some(&l1_bank),
        );

        let next_l1_bank = Arc::new(Bank::new_from_parent(
            l1_bank.clone(),
            SlotLeader::default(),
            l1_bank.slot().saturating_add(1),
        ));
        runtime.reanchor_to_l1_parent(next_l1_bank);

        let fee_payer = Keypair::new();
        fund_account(&runtime.bank(), &fee_payer.pubkey(), 1_000_000_000);
        let instruction =
            solana_instruction::Instruction::new_with_bytes(owner_program, &[], vec![]);
        let transaction = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            runtime.bank().last_blockhash(),
        );
        runtime
            .bank()
            .process_transaction(&transaction)
            .expect("delegated owner program should stay executable after reanchor");

        runtime.shutdown();
    }

    #[test]
    fn test_system_owned_delegation_keeps_system_builtin_executable() {
        let (parent_bank, mut runtime) = create_runtime();
        runtime.activate();

        let delegated_signer = Keypair::new();
        let delegated_l1_account =
            AccountSharedData::new(1_000_000_000, 0, &runtime.portal_program_id);
        runtime.handle_delegation_inner(
            &delegated_signer.pubkey(),
            delegated_l1_account,
            Some(system_program::id()),
            Some(&parent_bank),
        );

        let recipient = Pubkey::new_unique();
        let transaction = Transaction::new_signed_with_payer(
            &[transfer(&delegated_signer.pubkey(), &recipient, 1_000_000)],
            Some(&delegated_signer.pubkey()),
            &[&delegated_signer],
            runtime.bank().last_blockhash(),
        );
        let versioned_transaction = VersionedTransaction::from(transaction);

        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![bincode::serialize(&versioned_transaction).unwrap()],
            &SendTransactionServiceStats::default(),
        );

        assert_eq!(runtime.bank().get_balance(&recipient), 1_000_000);
        runtime.shutdown();
    }

    #[test]
    fn test_undelegation_request_freezes_er_account_writes() {
        let (parent_bank, mut runtime) = create_runtime();
        runtime.activate();

        let delegated_signer = Keypair::new();
        let delegated = delegated_signer.pubkey();
        runtime.handle_delegation_inner(
            &delegated,
            AccountSharedData::new(1_000_000_000, 0, &runtime.portal_program_id),
            Some(system_program::id()),
            Some(&parent_bank),
        );
        runtime.handle_undelegation_request(&delegated, Pubkey::new_unique(), false);

        let recipient = Pubkey::new_unique();
        let transaction = Transaction::new_signed_with_payer(
            &[transfer(&delegated, &recipient, 1_000_000)],
            Some(&delegated),
            &[&delegated_signer],
            runtime.bank().last_blockhash(),
        );
        TransactionClient::send_transactions_in_batch(
            &runtime._tx_client,
            vec![bincode::serialize(&VersionedTransaction::from(transaction)).unwrap()],
            &SendTransactionServiceStats::default(),
        );

        assert_eq!(runtime.bank().get_balance(&recipient), 0);
        assert_eq!(runtime.bank().get_balance(&delegated), 1_000_000_000);
        runtime.shutdown();
    }

    #[test]
    fn test_refresh_delegated_owner_programs_updates_programdata_and_invalidates_cache() {
        agave_logger::setup();

        let (parent_bank, mut runtime) = create_runtime();

        let program_bytes = std::fs::read("../programs/bpf_loader/test_elfs/out/noop_aligned.so")
            .expect("noop ELF should exist");
        let l1_bank = Arc::new(Bank::new_from_parent(
            parent_bank.clone(),
            SlotLeader::default(),
            parent_bank.slot().saturating_add(1),
        ));
        let portal_program_id = runtime.portal_program_id;
        let owner_program = Pubkey::new_unique();
        let programdata_address = Pubkey::new_unique();
        let delegated_pubkey = Pubkey::new_unique();
        let mut delegated_l1_snapshot = AccountSharedData::new(1_000_000, 4, &portal_program_id);
        delegated_l1_snapshot
            .data_as_mut_slice()
            .copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        l1_bank.store_account(&delegated_pubkey, &delegated_l1_snapshot);
        store_delegation_record(
            &l1_bank,
            &portal_program_id,
            &delegated_pubkey,
            &owner_program,
            0,
        );
        store_upgradeable_owner_program(
            &l1_bank,
            &owner_program,
            &programdata_address,
            l1_bank.slot(),
            &program_bytes,
        );
        runtime.handle_delegation_inner(
            &delegated_pubkey,
            delegated_l1_snapshot,
            Some(owner_program),
            Some(&l1_bank),
        );

        let fee_payer = Keypair::new();
        fund_account(&runtime.bank(), &fee_payer.pubkey(), 1_000_000_000);
        let instruction =
            solana_instruction::Instruction::new_with_bytes(owner_program, &[], vec![]);
        let transaction = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            runtime.bank().last_blockhash(),
        );
        runtime
            .bank()
            .process_transaction(&transaction)
            .expect("noop program should execute and populate ER ProgramCache");
        assert!(!runtime
            .bank()
            .get_transaction_processor()
            .global_program_cache
            .read()
            .unwrap()
            .get_slot_versions_for_tests(&owner_program)
            .is_empty());

        let l1_upgrade_bank = Bank::new_from_parent(
            l1_bank.clone(),
            SlotLeader::default(),
            l1_bank.slot().saturating_add(1),
        );
        store_upgradeable_owner_program(
            &l1_upgrade_bank,
            &owner_program,
            &programdata_address,
            l1_upgrade_bank.slot(),
            &program_bytes,
        );
        let upgraded_programdata = l1_upgrade_bank.get_account(&programdata_address).unwrap();

        runtime.refresh_delegated_owner_programs_from_l1(&l1_upgrade_bank);

        let er_programdata = runtime
            .bank()
            .get_account(&programdata_address)
            .expect("upgraded programdata should be hydrated into ER");
        assert_eq!(er_programdata.data(), upgraded_programdata.data());
        assert!(runtime
            .bank()
            .get_transaction_processor()
            .global_program_cache
            .read()
            .unwrap()
            .get_slot_versions_for_tests(&owner_program)
            .is_empty());

        runtime.shutdown();
    }

    #[test]
    fn test_delegation_validation_valid() {
        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();
        let owner_program = Pubkey::new_unique();
        let delegated_pubkey = Pubkey::new_unique();
        let grid_id = 7;

        let account = AccountSharedData::new(1_000_000, 0, &portal_program_id);
        parent_bank.store_account(&delegated_pubkey, &account);
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated_pubkey,
            &owner_program,
            grid_id,
        );
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![delegated_pubkey],
        };

        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();

        assert!(runtime.delegated_accounts().contains(&delegated_pubkey));
        let snapshot = runtime
            .initial_account_snapshot(&delegated_pubkey)
            .expect("L1 snapshot should be stored");
        assert_eq!(snapshot.owner(), &portal_program_id);

        let er_account = runtime
            .bank()
            .get_account(&delegated_pubkey)
            .expect("delegated account should be visible in ER");
        assert_eq!(er_account.owner(), &owner_program);

        runtime.shutdown();
    }

    #[test]
    fn test_delegation_validation_missing_record() {
        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();
        let delegated_pubkey = Pubkey::new_unique();

        let account = AccountSharedData::new(1_000_000, 0, &portal_program_id);
        parent_bank.store_account(&delegated_pubkey, &account);
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![delegated_pubkey],
        };

        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();

        assert!(!runtime.delegated_accounts().contains(&delegated_pubkey));
        assert!(runtime
            .initial_account_snapshot(&delegated_pubkey)
            .is_none());

        runtime.shutdown();
    }

    #[test]
    fn test_delegation_validation_wrong_grid() {
        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();
        let owner_program = Pubkey::new_unique();
        let delegated_pubkey = Pubkey::new_unique();

        let account = AccountSharedData::new(1_000_000, 0, &portal_program_id);
        parent_bank.store_account(&delegated_pubkey, &account);
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated_pubkey,
            &owner_program,
            41,
        );
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 42,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![delegated_pubkey],
        };

        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();

        assert!(!runtime.delegated_accounts().contains(&delegated_pubkey));
        assert!(runtime
            .initial_account_snapshot(&delegated_pubkey)
            .is_none());

        runtime.shutdown();
    }

    #[test]
    fn test_delegation_validation_wrong_owner() {
        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();
        let wrong_owner_program = Pubkey::new_unique();
        let delegated_pubkey = Pubkey::new_unique();

        let account = AccountSharedData::new(1_000_000, 0, &wrong_owner_program);
        parent_bank.store_account(&delegated_pubkey, &account);
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![delegated_pubkey],
        };

        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();

        assert!(!runtime.delegated_accounts().contains(&delegated_pubkey));

        runtime.shutdown();
    }

    #[test]
    fn test_delegation_validation_nonexistent() {
        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();
        let nonexistent_pubkey = Pubkey::new_unique();

        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![nonexistent_pubkey],
        };

        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();

        assert!(!runtime.delegated_accounts().contains(&nonexistent_pubkey));

        runtime.shutdown();
    }

    #[test]
    fn test_delegation_validation_multiple() {
        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();
        let owner_program1 = Pubkey::new_unique();
        let owner_program2 = Pubkey::new_unique();

        let delegated1 = Pubkey::new_unique();
        let delegated2 = Pubkey::new_unique();
        let wrong_owner = Pubkey::new_unique();

        let account1 = AccountSharedData::new(1_000_000, 0, &portal_program_id);
        let account2 = AccountSharedData::new(2_000_000, 0, &portal_program_id);
        let account3 = AccountSharedData::new(3_000_000, 0, &Pubkey::new_unique()); // wrong owner

        parent_bank.store_account(&delegated1, &account1);
        parent_bank.store_account(&delegated2, &account2);
        parent_bank.store_account(&wrong_owner, &account3);
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated1,
            &owner_program1,
            0,
        );
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated2,
            &owner_program2,
            0,
        );
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![delegated1, delegated2, wrong_owner, Pubkey::new_unique()],
        };

        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();

        assert_eq!(runtime.delegated_accounts().len(), 2);
        assert!(runtime.delegated_accounts().contains(&delegated1));
        assert!(runtime.delegated_accounts().contains(&delegated2));

        assert!(runtime.initial_account_snapshot(&delegated1).is_some());
        assert!(runtime.initial_account_snapshot(&delegated2).is_some());
        assert_eq!(
            runtime.bank().get_account(&delegated1).unwrap().owner(),
            &owner_program1
        );
        assert_eq!(
            runtime.bank().get_account(&delegated2).unwrap().owner(),
            &owner_program2
        );

        runtime.shutdown();
    }

    #[test]
    fn test_rpc_get_delegated_accounts() {
        agave_logger::setup();

        let parent_bank = create_test_bank();
        let portal_program_id = Pubkey::new_unique();

        let delegated1 = Pubkey::new_unique();
        let delegated2 = Pubkey::new_unique();
        let owner_program1 = Pubkey::new_unique();
        let owner_program2 = Pubkey::new_unique();
        let account1 = AccountSharedData::new(1_000_000, 0, &portal_program_id);
        let account2 = AccountSharedData::new(2_000_000, 0, &portal_program_id);
        parent_bank.store_account(&delegated1, &account1);
        parent_bank.store_account(&delegated2, &account2);
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated1,
            &owner_program1,
            0,
        );
        store_delegation_record(
            &parent_bank,
            &portal_program_id,
            &delegated2,
            &owner_program2,
            0,
        );
        parent_bank.freeze();

        let cluster_info = create_test_cluster_info();
        let settings = EphemeralRollupSettings {
            session_pda: Pubkey::new_unique(),
            grid_id: 0,
            ttl_slots: 100,
            fee_cap: 1000,
            er_fee_structure: EphemeralRollupSettings::zero_fee_structure(),
            delegated_accounts: vec![delegated1, delegated2],
        };

        let mut runtime = EphemeralRuntime::new(
            Arc::new(parent_bank),
            cluster_info,
            settings,
            find_free_addr(),
            find_free_addr(),
            find_free_addr(),
            portal_program_id,
            Arc::new(Keypair::new()),
        )
        .unwrap();

        // Call getDelegatedAccounts via RPC
        let rpc_client = rpc_client(&runtime);
        wait_for_rpc_ready(&rpc_client);
        let accounts: Vec<String> = rpc_client
            .send(
                solana_rpc_client_types::request::RpcRequest::Custom {
                    method: "getDelegatedAccounts",
                },
                serde_json::Value::Null,
            )
            .unwrap();

        assert_eq!(accounts.len(), 2);

        let account_set: HashSet<String> = accounts.into_iter().collect();
        assert!(account_set.contains(&delegated1.to_string()));
        assert!(account_set.contains(&delegated2.to_string()));

        runtime.shutdown();
    }

    /// Regression: https://linear / devnet panic observed at
    /// `accounts-db/src/accounts_db.rs:4229` — `purge_slot_cache_pubkeys`
    /// asserts that the purged slot has no backing storage entry. On a
    /// long-running devnet validator the L1 eventually reaches a slot that
    /// the ER has already populated in the shared `AccountsDb`, and the
    /// assertion fires.
    ///
    /// `er_slot_for` must place the ER far enough ahead of the parent that
    /// L1 can never realistically catch up during a session. The old
    /// implementation only kept the ER within the parent's epoch and fell
    /// through to `parent.slot() + 1` once the parent was past the
    /// "last quarter of the epoch" watermark — i.e. zero effective gap.
    #[test]
    fn test_er_slot_stays_far_ahead_of_parent() {
        use solana_genesis_config::GenesisConfig;
        // Minimum gap ER must keep from L1. At 2.5 slots/s, 2^30 slots is
        // ~13 years of continuous L1 advancement. Anything smaller is
        // reachable on a real long-running network.
        const MIN_GAP: u64 = 1u64 << 30;

        // Case 1: fresh parent bank at slot 0.
        let fresh_parent = Arc::new(create_test_bank());
        let er_slot = EphemeralRuntime::er_slot_for(&fresh_parent);
        assert!(
            er_slot.saturating_sub(fresh_parent.slot()) >= MIN_GAP,
            "fresh parent: ER slot {} is only {} slots ahead of parent slot {}; need at least {}",
            er_slot,
            er_slot - fresh_parent.slot(),
            fresh_parent.slot(),
            MIN_GAP,
        );

        // Case 2: parent bank deep into an epoch — simulates a long-running
        // mainnet/devnet validator. We construct a chain of child banks
        // whose final slot lands past the old `er_base` watermark
        // (`epoch_start + slots_per_epoch * 3 / 4`) which is where the old
        // implementation collapsed the gap to 1.
        let genesis_config = GenesisConfig::new(&[], &[]);
        let root_bank = Arc::new(Bank::new_for_tests(&genesis_config));
        let slots_per_epoch = root_bank.get_slots_in_epoch(root_bank.epoch());
        // Pick a target slot in the final quarter of epoch 0 so that the
        // old `er_base = slots_per_epoch * 3 / 4` is exceeded.
        let target_slot = slots_per_epoch - 4;
        let mut parent = root_bank;
        for s in 1..=target_slot {
            let next = Bank::new_from_parent(parent, SlotLeader::default(), s);
            parent = Arc::new(next);
        }
        assert!(
            parent.slot() > slots_per_epoch * 3 / 4,
            "test setup: parent.slot {} should be past 3/4 of epoch {}",
            parent.slot(),
            slots_per_epoch
        );

        let er_slot = EphemeralRuntime::er_slot_for(&parent);
        assert!(
            er_slot.saturating_sub(parent.slot()) >= MIN_GAP,
            "late-epoch parent: ER slot {} is only {} slots ahead of parent slot {}; need at \
             least {} to avoid L1/ER AccountsDb collisions",
            er_slot,
            er_slot - parent.slot(),
            parent.slot(),
            MIN_GAP,
        );
    }
}
