#[cfg(feature = "checkpoint-continuity-v2")]
mod continuity_v2;
#[cfg(test)]
mod live_cadence;
#[cfg(test)]
mod live_checkpoint;
#[cfg(all(test, feature = "proof-coordinator"))]
mod live_coordinator;
#[cfg(test)]
mod live_settlement;

use {
    crate::{
        checkpoint::{
            build_checkpoint_artifact_v1, state_root_v1, CheckpointAccountEffectV1,
            CheckpointArtifactV1, CheckpointStepInputV1, CheckpointTransactionEffectV1,
            ReadonlyL1ValueV1, StateAccountValueV1, CANONICAL_CHECKPOINT_STEPS_V1,
            CHECKPOINT_FORMAT_VERSION_V1,
        },
        portal_state::{try_parse_raw_portal_account, PortalAccount},
        settlement::{TokenWithdrawalPayoutEvent, WithdrawalPayoutEvent},
        unsettled_state::UnsettledStateStore,
    },
    log::{debug, trace, warn},
    solana_account::{
        state_traits::StateMutWincode, AccountSharedData, ReadableAccount, WritableAccount,
    },
    solana_clock::Slot,
    solana_keypair::Keypair,
    solana_leader_schedule::SlotLeader,
    solana_loader_v3_interface::state::UpgradeableLoaderState,
    solana_message::{v0::LoadedAddresses, AddressLoader, VersionedMessage},
    solana_pubkey::Pubkey,
    solana_rpc::{
        er_history::{ErHistoryStore, ErReplayAccountSnapshot, ErReplayCapture},
        northstar::NorthStarSyncStatus,
        rpc_subscriptions::RpcSubscriptions,
    },
    solana_runtime::{
        bank::Bank,
        bank_forks::BankForks,
        commitment::{BlockCommitmentCache, CommitmentSlots},
        transaction_balances::compile_collected_balances,
    },
    solana_sdk_ids::{bpf_loader, bpf_loader_upgradeable, native_loader, system_program, sysvar},
    solana_send_transaction_service::send_transaction_service_stats::SendTransactionServiceStats,
    solana_sha256_hasher::hashv,
    solana_svm::{
        account_loader::PROGRAM_OWNERS, transaction_balances::BalanceCollector,
        transaction_commit_result::TransactionCommitResult,
        transaction_processor::ExecutionRecordingConfig,
    },
    solana_svm_timings::ExecuteTimings,
    solana_tls_utils::NotifyKeyUpdate,
    solana_transaction::versioned::VersionedTransaction,
    solana_transaction_status::{
        map_inner_instructions, TransactionStatusMeta, VersionedTransactionWithStatusMeta,
    },
    std::{
        collections::{BTreeMap, HashMap, HashSet},
        error::Error,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex, RwLock,
        },
    },
};

/// Sonic: Local ER batch interface retained after upstream specialized its sender to TPU.
pub(crate) trait TransactionClient {
    fn send_transactions_in_batch(
        &self,
        wire_transactions: Vec<Vec<u8>>,
        stats: &SendTransactionServiceStats,
    );
}

type TransactionAccountSnapshot = Vec<(Pubkey, AccountSharedData, AccountSharedData, bool)>;
pub(crate) type SharedLineageStoreV2 =
    Arc<Mutex<crate::lineage_store_v2::CheckpointLineageStoreV2>>;

#[derive(Default)]
struct CheckpointCaptureV1 {
    session: Option<Pubkey>,
    state_accounts: BTreeMap<Pubkey, StateAccountValueV1>,
    steps: Vec<CheckpointStepInputV1>,
    completed: Option<CheckpointArtifactV1>,
}

#[derive(Clone)]
struct L1DelegationContext {
    bank: Arc<Bank>,
    grid_id: u64,
}

#[derive(Clone, Copy)]
struct TokenDepositContext {
    account: Pubkey,
    payer: Pubkey,
    cursor: Pubkey,
    ingress: Option<northstar_zk_types::continuity::IngressRecordV2>,
}

pub struct EphemeralTransactionClient {
    l1_delegation_context: Arc<RwLock<Option<L1DelegationContext>>>,
    bank_forks: Arc<RwLock<BankForks>>,
    /// Serializes ER bank mutations with SlotAdvancer and deposit/delegation writes.
    bank_operation_lock: Arc<Mutex<()>>,
    /// Set of delegated account pubkeys for filtering.
    /// Wrapped in RwLock because new delegations can arrive from L1 at runtime.
    delegated_accounts: Arc<RwLock<HashSet<Pubkey>>>,
    frozen_accounts: Arc<RwLock<HashSet<Pubkey>>>,
    /// Accounts that have been written to on this ER.
    /// Once touched, their balance is "real" (not inherited from L1).
    touched_accounts: Arc<RwLock<HashSet<Pubkey>>>,
    /// Sonic: Thin in-memory ER account overlay. This is the source of truth
    /// for ER-local writes across L1 reanchors; the current Bank is rehydrated
    /// from it so existing SVM/RPC paths keep working.
    er_account_overlay: Arc<RwLock<HashMap<Pubkey, AccountSharedData>>>,
    /// When false, all transactions are rejected.
    /// Shared with EphemeralRuntime — set to true when a session is active.
    active: Arc<AtomicBool>,
    /// In-memory ER transaction history shared with RPC handlers.
    er_history_store: Arc<ErHistoryStore>,
    /// ER PubSub notifier. Wired after `RpcSubscriptions` is constructed.
    rpc_subscriptions: Arc<RwLock<Option<Arc<RpcSubscriptions>>>>,
    /// ER RPC commitment cache.
    /// Transaction execution updates only the processed slot; confirmed/finalized
    /// continue to advance through the slot advancer's frozen-bank path.
    block_commitment_cache: Arc<RwLock<BlockCommitmentCache>>,
    transaction_max_age: usize,
    portal_program_id: Pubkey,
    session_pda: Arc<RwLock<Option<Pubkey>>>,
    withdrawal_payout_events: Arc<RwLock<Vec<WithdrawalPayoutEvent>>>,
    token_withdrawal_payout_events: Arc<RwLock<Vec<TokenWithdrawalPayoutEvent>>>,
    /// Successful ER signatures persist across L1 reanchors, whose new bank has
    /// the L1 parent's status cache rather than the old ER bank's cache.
    processed_signatures: Arc<RwLock<HashMap<solana_signature::Signature, Slot>>>,
    unsettled_state_store: Arc<UnsettledStateStore>,
    sync_status: Arc<NorthStarSyncStatus>,
    checkpoint_capture: Arc<RwLock<CheckpointCaptureV1>>,
    lineage_v2: Arc<RwLock<Option<SharedLineageStoreV2>>>,
    pending_ingress_v2: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(feature = "vrf-candidate-capture")]
    candidate_capture: Arc<RwLock<Option<Arc<crate::vrf_candidate_capture::CandidateCaptureSink>>>>,
}

impl Clone for EphemeralTransactionClient {
    fn clone(&self) -> Self {
        Self {
            l1_delegation_context: Arc::clone(&self.l1_delegation_context),
            bank_forks: Arc::clone(&self.bank_forks),
            bank_operation_lock: Arc::clone(&self.bank_operation_lock),
            delegated_accounts: Arc::clone(&self.delegated_accounts),
            frozen_accounts: Arc::clone(&self.frozen_accounts),
            touched_accounts: Arc::clone(&self.touched_accounts),
            er_account_overlay: Arc::clone(&self.er_account_overlay),
            active: Arc::clone(&self.active),
            er_history_store: Arc::clone(&self.er_history_store),
            rpc_subscriptions: Arc::clone(&self.rpc_subscriptions),
            block_commitment_cache: Arc::clone(&self.block_commitment_cache),
            transaction_max_age: self.transaction_max_age,
            portal_program_id: self.portal_program_id,
            session_pda: Arc::clone(&self.session_pda),
            withdrawal_payout_events: Arc::clone(&self.withdrawal_payout_events),
            token_withdrawal_payout_events: Arc::clone(&self.token_withdrawal_payout_events),
            processed_signatures: Arc::clone(&self.processed_signatures),
            unsettled_state_store: Arc::clone(&self.unsettled_state_store),
            sync_status: Arc::clone(&self.sync_status),
            checkpoint_capture: Arc::clone(&self.checkpoint_capture),
            lineage_v2: Arc::clone(&self.lineage_v2),
            pending_ingress_v2: Arc::clone(&self.pending_ingress_v2),
            #[cfg(feature = "vrf-candidate-capture")]
            candidate_capture: Arc::clone(&self.candidate_capture),
        }
    }
}

pub(crate) struct EphemeralTransactionClientOptions {
    l1_delegation_context: Option<L1DelegationContext>,
    er_account_overlay: Arc<RwLock<HashMap<Pubkey, AccountSharedData>>>,
    frozen_accounts: Arc<RwLock<HashSet<Pubkey>>>,
    er_history_store: Arc<ErHistoryStore>,
    block_commitment_cache: Arc<RwLock<BlockCommitmentCache>>,
    transaction_max_age: usize,
    portal_program_id: Pubkey,
    session_pda: Arc<RwLock<Option<Pubkey>>>,
    withdrawal_payout_events: Arc<RwLock<Vec<WithdrawalPayoutEvent>>>,
    unsettled_state_store: Arc<UnsettledStateStore>,
    token_withdrawal_payout_events: Arc<RwLock<Vec<TokenWithdrawalPayoutEvent>>>,
    sync_status: Arc<NorthStarSyncStatus>,
}

impl EphemeralTransactionClientOptions {
    pub(crate) fn new(
        er_account_overlay: Arc<RwLock<HashMap<Pubkey, AccountSharedData>>>,
        er_history_store: Arc<ErHistoryStore>,
        block_commitment_cache: Arc<RwLock<BlockCommitmentCache>>,
    ) -> Self {
        Self {
            l1_delegation_context: None,
            er_account_overlay,
            frozen_accounts: Arc::new(RwLock::new(HashSet::new())),
            er_history_store,
            block_commitment_cache,
            transaction_max_age: crate::DEFAULT_ER_TRANSACTION_MAX_AGE,
            portal_program_id: Pubkey::default(),
            session_pda: Arc::new(RwLock::new(None)),
            withdrawal_payout_events: Arc::new(RwLock::new(Vec::new())),
            unsettled_state_store: Arc::new(UnsettledStateStore::default()),
            token_withdrawal_payout_events: Arc::new(RwLock::new(Vec::new())),
            sync_status: Arc::new(NorthStarSyncStatus::new(0)),
        }
    }

    pub(crate) fn with_l1_delegation_bank(mut self, bank: Arc<Bank>, grid_id: u64) -> Self {
        self.l1_delegation_context = Some(L1DelegationContext { bank, grid_id });
        self
    }

    pub(crate) fn with_transaction_max_age(mut self, transaction_max_age: usize) -> Self {
        self.transaction_max_age = transaction_max_age;
        self
    }

    pub(crate) fn with_withdrawal_payout_events(
        mut self,
        portal_program_id: Pubkey,
        session_pda: Arc<RwLock<Option<Pubkey>>>,
        withdrawal_payout_events: Arc<RwLock<Vec<WithdrawalPayoutEvent>>>,
        token_withdrawal_payout_events: Arc<RwLock<Vec<TokenWithdrawalPayoutEvent>>>,
    ) -> Self {
        self.portal_program_id = portal_program_id;
        self.session_pda = session_pda;
        self.withdrawal_payout_events = withdrawal_payout_events;
        self.token_withdrawal_payout_events = token_withdrawal_payout_events;
        self
    }

    pub(crate) fn with_unsettled_state_store(
        mut self,
        unsettled_state_store: Arc<UnsettledStateStore>,
    ) -> Self {
        self.unsettled_state_store = unsettled_state_store;
        self
    }

    pub(crate) fn with_sync_status(mut self, sync_status: Arc<NorthStarSyncStatus>) -> Self {
        self.sync_status = sync_status;
        self
    }

    pub(crate) fn with_frozen_accounts(
        mut self,
        frozen_accounts: Arc<RwLock<HashSet<Pubkey>>>,
    ) -> Self {
        self.frozen_accounts = frozen_accounts;
        self
    }
}

impl EphemeralTransactionClient {
    pub fn new(
        bank_forks: Arc<RwLock<BankForks>>,
        bank_operation_lock: Arc<Mutex<()>>,
        delegated_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        touched_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        active: Arc<AtomicBool>,
    ) -> Self {
        Self::new_with_history_and_overlay(
            bank_forks,
            bank_operation_lock,
            delegated_accounts,
            touched_accounts,
            active,
            Arc::new(RwLock::new(HashMap::new())),
        )
    }

    pub(crate) fn new_with_history_and_overlay(
        bank_forks: Arc<RwLock<BankForks>>,
        bank_operation_lock: Arc<Mutex<()>>,
        delegated_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        touched_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        active: Arc<AtomicBool>,
        er_account_overlay: Arc<RwLock<HashMap<Pubkey, AccountSharedData>>>,
    ) -> Self {
        Self::new_with_history_overlay(
            bank_forks,
            bank_operation_lock,
            delegated_accounts,
            touched_accounts,
            active,
            er_account_overlay,
            Arc::new(ErHistoryStore::default()),
        )
    }

    pub fn new_with_history(
        bank_forks: Arc<RwLock<BankForks>>,
        bank_operation_lock: Arc<Mutex<()>>,
        delegated_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        touched_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        active: Arc<AtomicBool>,
        er_history_store: Arc<ErHistoryStore>,
    ) -> Self {
        Self::new_with_history_overlay(
            bank_forks,
            bank_operation_lock,
            delegated_accounts,
            touched_accounts,
            active,
            Arc::new(RwLock::new(HashMap::new())),
            er_history_store,
        )
    }

    pub(crate) fn new_with_history_overlay(
        bank_forks: Arc<RwLock<BankForks>>,
        bank_operation_lock: Arc<Mutex<()>>,
        delegated_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        touched_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        active: Arc<AtomicBool>,
        er_account_overlay: Arc<RwLock<HashMap<Pubkey, AccountSharedData>>>,
        er_history_store: Arc<ErHistoryStore>,
    ) -> Self {
        let block_commitment_cache = Self::new_block_commitment_cache_for_bank_forks(&bank_forks);
        Self::new_with_history_overlay_and_commitment_cache(
            bank_forks,
            bank_operation_lock,
            delegated_accounts,
            touched_accounts,
            active,
            er_account_overlay,
            er_history_store,
            block_commitment_cache,
        )
    }

    pub fn new_with_history_and_commitment_cache(
        bank_forks: Arc<RwLock<BankForks>>,
        bank_operation_lock: Arc<Mutex<()>>,
        delegated_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        touched_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        active: Arc<AtomicBool>,
        er_history_store: Arc<ErHistoryStore>,
        block_commitment_cache: Arc<RwLock<BlockCommitmentCache>>,
    ) -> Self {
        Self::new_with_history_overlay_and_commitment_cache(
            bank_forks,
            bank_operation_lock,
            delegated_accounts,
            touched_accounts,
            active,
            Arc::new(RwLock::new(HashMap::new())),
            er_history_store,
            block_commitment_cache,
        )
    }

    pub(crate) fn new_with_history_overlay_and_commitment_cache(
        bank_forks: Arc<RwLock<BankForks>>,
        bank_operation_lock: Arc<Mutex<()>>,
        delegated_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        touched_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        active: Arc<AtomicBool>,
        er_account_overlay: Arc<RwLock<HashMap<Pubkey, AccountSharedData>>>,
        er_history_store: Arc<ErHistoryStore>,
        block_commitment_cache: Arc<RwLock<BlockCommitmentCache>>,
    ) -> Self {
        Self::new_with_options(
            bank_forks,
            bank_operation_lock,
            delegated_accounts,
            touched_accounts,
            active,
            EphemeralTransactionClientOptions::new(
                er_account_overlay,
                er_history_store,
                block_commitment_cache,
            ),
        )
    }

    pub(crate) fn new_with_options(
        bank_forks: Arc<RwLock<BankForks>>,
        bank_operation_lock: Arc<Mutex<()>>,
        delegated_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        touched_accounts: Arc<RwLock<HashSet<Pubkey>>>,
        active: Arc<AtomicBool>,
        options: EphemeralTransactionClientOptions,
    ) -> Self {
        Self {
            l1_delegation_context: Arc::new(RwLock::new(options.l1_delegation_context)),
            bank_forks,
            bank_operation_lock,
            delegated_accounts,
            frozen_accounts: options.frozen_accounts,
            touched_accounts,
            er_account_overlay: options.er_account_overlay,
            active,
            er_history_store: options.er_history_store,
            rpc_subscriptions: Arc::new(RwLock::new(None)),
            block_commitment_cache: options.block_commitment_cache,
            transaction_max_age: options.transaction_max_age,
            portal_program_id: options.portal_program_id,
            session_pda: options.session_pda,
            withdrawal_payout_events: options.withdrawal_payout_events,
            token_withdrawal_payout_events: options.token_withdrawal_payout_events,
            processed_signatures: Arc::new(RwLock::new(HashMap::new())),
            unsettled_state_store: options.unsettled_state_store,
            sync_status: options.sync_status,
            checkpoint_capture: Arc::new(RwLock::new(CheckpointCaptureV1::default())),
            lineage_v2: Arc::new(RwLock::new(None)),
            pending_ingress_v2: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(feature = "vrf-candidate-capture")]
            candidate_capture: Arc::new(RwLock::new(None)),
        }
    }

    fn new_block_commitment_cache_for_bank_forks(
        bank_forks: &Arc<RwLock<BankForks>>,
    ) -> Arc<RwLock<BlockCommitmentCache>> {
        let slot = bank_forks.read().unwrap().working_bank().slot();
        Arc::new(RwLock::new(BlockCommitmentCache::new(
            HashMap::new(),
            0,
            CommitmentSlots {
                slot,
                root: slot,
                highest_confirmed_slot: slot,
                highest_super_majority_root: slot,
            },
        )))
    }

    /// Update alongside ER bank replacement while bank_operation_lock is held.
    pub(crate) fn set_l1_delegation_bank(&self, bank: Arc<Bank>, grid_id: u64) {
        *self.l1_delegation_context.write().unwrap() = Some(L1DelegationContext { bank, grid_id });
    }

    fn recover_l1_delegations(
        &self,
        bank: &Bank,
        transaction: &VersionedTransaction,
    ) -> std::io::Result<usize> {
        if self.lineage_store_v2().is_some() {
            return Ok(0);
        }
        let Some(context) = self.l1_delegation_context.read().unwrap().clone() else {
            return Ok(0);
        };
        if self.session_pda.read().unwrap().is_none() || transaction.sanitize().is_err() {
            return Ok(0);
        }
        let mut delegated = self.delegated_accounts.read().unwrap().clone();
        let touched = self.touched_accounts.read().unwrap().clone();
        let frozen = self.frozen_accounts.read().unwrap().clone();
        let mut accounts = Vec::new();
        let mut programs = HashMap::new();
        let mut signature_verified = false;
        for key in Self::writable_accounts_for_batch(bank, std::slice::from_ref(transaction)) {
            if delegated.contains(&key) || frozen.contains(&key) {
                continue;
            }
            let Some(mut account) = context.bank.get_account(&key) else {
                continue;
            };
            if account.owner() != &self.portal_program_id || account.executable() {
                continue;
            }
            if !signature_verified {
                if transaction.verify_and_hash_message().is_err() {
                    return Ok(0);
                }
                signature_verified = true;
            }
            let (record_key, bump) =
                northstar_portal::find_delegation_record_pda(&self.portal_program_id, &key);
            let Some(record_account) = context.bank.get_account(&record_key) else {
                continue;
            };
            if record_account.owner() != &self.portal_program_id {
                continue;
            }
            let Some(PortalAccount::DelegationRecord(record)) =
                try_parse_raw_portal_account(record_account.data())
            else {
                continue;
            };
            if record.grid_id != context.grid_id || record.bump != bump {
                continue;
            }
            let (request_key, _) = Pubkey::find_program_address(
                &[b"undelegation_request", key.as_ref()],
                &self.portal_program_id,
            );
            if context
                .bank
                .get_account(&request_key)
                .is_some_and(|request| {
                    request.owner() != &system_program::id()
                        || !request.data().is_empty()
                        || request.executable()
                })
            {
                self.frozen_accounts.write().unwrap().insert(key);
                return Ok(0);
            }
            let Some(program) = context.bank.get_account(&record.owner_program) else {
                continue;
            };
            if !program.executable() {
                continue;
            }
            if program.owner() != &native_loader::id() {
                if program.owner() == &bpf_loader_upgradeable::id() {
                    let Ok(UpgradeableLoaderState::Program {
                        programdata_address,
                    }) = program.state()
                    else {
                        continue;
                    };
                    let Some(programdata) = context.bank.get_account(&programdata_address) else {
                        continue;
                    };
                    if programdata.owner() != &bpf_loader_upgradeable::id() {
                        continue;
                    }
                    programs.insert(programdata_address, programdata);
                }
                programs.insert(record.owner_program, program);
            }
            account.set_owner(record.owner_program);
            if touched.contains(&key) {
                // Recovered ER state may be newer than L1; restore its binding, not its baseline.
                let Some(restored) = self.er_account_overlay.read().unwrap().get(&key).cloned()
                else {
                    continue;
                };
                if restored.owner() != &record.owner_program {
                    continue;
                }
                account = restored;
            }
            accounts.push((key, account));
            delegated.insert(key);
        }
        if accounts.is_empty()
            || !Self::is_transaction_allowed_on_bank_with_policy(
                bank,
                transaction,
                &delegated,
                &touched,
                true,
            )
        {
            return Ok(0);
        }
        let keys = accounts.iter().map(|(key, _)| *key).collect::<Vec<_>>();
        self.unsettled_state_store
            .append_update(&accounts, &keys, None, None, &[])?;
        let mut reloadable = Vec::new();
        for (key, account) in programs {
            if account.executable() && PROGRAM_OWNERS.contains(account.owner()) {
                reloadable.push(key);
            }
            bank.store_account(&key, &account);
        }
        bank.remove_programs_from_cache(reloadable);
        for (key, account) in &accounts {
            bank.store_account(key, account);
        }
        self.er_account_overlay.write().unwrap().extend(accounts);
        self.delegated_accounts
            .write()
            .unwrap()
            .extend(keys.iter().copied());
        self.touched_accounts
            .write()
            .unwrap()
            .extend(keys.iter().copied());
        Ok(keys.len())
    }

    pub fn set_rpc_subscriptions(&self, rpc_subscriptions: Arc<RpcSubscriptions>) {
        *self.rpc_subscriptions.write().unwrap() = Some(rpc_subscriptions);
    }

    pub(crate) fn clear_processed_signatures(&self) {
        self.processed_signatures.write().unwrap().clear();
    }

    pub(crate) fn restore_processed_signatures(
        &self,
        signatures: Vec<(solana_signature::Signature, Slot)>,
    ) {
        self.processed_signatures
            .write()
            .unwrap()
            .extend(signatures);
    }

    fn has_processed_signature(&self, tx: &VersionedTransaction) -> bool {
        tx.signatures.first().is_some_and(|signature| {
            self.processed_signatures
                .read()
                .unwrap()
                .contains_key(signature)
        })
    }

    fn record_processed_signatures(
        &self,
        bank: &Bank,
        txs: &[VersionedTransaction],
        commit_results: &[TransactionCommitResult],
    ) {
        if self.session_pda.read().unwrap().is_none() {
            return;
        }

        let min_slot = bank.slot().saturating_sub(self.transaction_max_age as u64);
        let mut signatures = self.processed_signatures.write().unwrap();
        signatures.retain(|_, slot| *slot >= min_slot);
        for (tx, commit_result) in txs.iter().zip(commit_results) {
            if commit_result.as_ref().is_ok_and(|committed_tx| {
                committed_tx.status.is_ok() || self.lineage_store_v2().is_some()
            }) {
                if let Some(signature) = tx.signatures.first() {
                    signatures.insert(*signature, bank.slot());
                }
            }
        }
    }

    pub fn bank(&self) -> Arc<Bank> {
        self.bank_forks.read().unwrap().working_bank()
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    pub(crate) fn set_pending_ingress_v2(&self, count: u64) {
        self.pending_ingress_v2.store(count, Ordering::Release);
    }

    pub(crate) fn lineage_store_v2(&self) -> Option<SharedLineageStoreV2> {
        self.lineage_v2.read().unwrap().clone()
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    pub(crate) fn install_lineage_store_v2(
        &self,
        store: crate::lineage_store_v2::CheckpointLineageStoreV2,
    ) {
        *self.lineage_v2.write().unwrap() = Some(Arc::new(Mutex::new(store)));
    }

    pub(crate) fn checkpoint_artifact_v2(
        &self,
    ) -> Option<crate::checkpoint_v2::CheckpointArtifactV2> {
        let store = self.lineage_store_v2()?;
        let store = store.lock().unwrap();
        borsh::from_slice(&store.sealed()?.artifact).ok()
    }

    pub(crate) fn checkpoint_artifact_v1(&self) -> Option<CheckpointArtifactV1> {
        self.checkpoint_capture.read().unwrap().completed.clone()
    }

    fn checkpoint_awaits_settlement(&self) -> bool {
        if self.pending_ingress_v2.load(Ordering::Acquire) != 0 {
            return true;
        }
        if let Some(store) = self.lineage_store_v2() {
            let store = store.lock().unwrap();
            return store.admission_capacity(self.bank().slot()) == 0;
        }
        let capture = self.checkpoint_capture.read().unwrap();
        capture.completed.is_some() || capture.steps.len() == CANONICAL_CHECKPOINT_STEPS_V1
    }

    pub(crate) fn seal_checkpoint_v2(
        &self,
        lineage: &SharedLineageStoreV2,
        prepare_plan: impl FnOnce(
            &Pubkey,
            Slot,
            &crate::continuity_v2::CommittedStateV2,
        ) -> std::io::Result<Option<crate::settlement::SettlementPlan>>,
    ) -> std::io::Result<bool> {
        let (base, batch, slot) = {
            let _guard = self.bank_operation_lock.lock().unwrap();
            let store = lineage.lock().unwrap();
            if store.sealed().is_some() {
                return Ok(true);
            }
            let batch = store.next_checkpoint_transitions();
            let Some(last) = batch.last() else {
                return Ok(false);
            };
            let slot = if batch.len() == store.unsealed().len() {
                self.bank().slot()
            } else {
                last.er_slot
            };
            (store.accepted_state().clone(), batch.to_vec(), slot)
        };
        let (artifact, state) =
            crate::checkpoint_v2::build_checkpoint_artifact_with_state_v2(&base, slot, &batch)
                .map_err(std::io::Error::other)?;
        let (checkpoint, _) = northstar_portal::find_checkpoint_pda(
            &self.portal_program_id,
            &artifact.checkpoint.session,
            slot,
        );
        let bytes = borsh::to_vec(&artifact)?;
        let plan = prepare_plan(&checkpoint, slot, &state)?;
        let _guard = self.bank_operation_lock.lock().unwrap();
        if !self
            .lineage_store_v2()
            .is_some_and(|current| Arc::ptr_eq(&current, lineage))
        {
            return Ok(false);
        }
        let mut store = lineage.lock().unwrap();
        // A trade in the same slot can move the prefix boundary. Retry on the next
        // bank instead of splitting the slot or publishing a stale settlement plan.
        if store.sealed().is_some()
            || store.accepted_state() != &base
            || store.next_checkpoint_transitions() != batch
            || store
                .unsealed()
                .get(batch.len())
                .is_some_and(|next| next.er_slot <= slot)
        {
            return Ok(false);
        }
        store.seal_with_plan(checkpoint.to_bytes(), slot, bytes, plan.as_ref())?;
        Ok(true)
    }

    pub(crate) fn seal_checkpoint_if_nonempty(&self) -> bool {
        if let Some(store) = self.lineage_store_v2() {
            return match self.seal_checkpoint_v2(&store, |_, _, _| Ok(None)) {
                Ok(sealed) => sealed,
                Err(error) => {
                    self.active.store(false, Ordering::Relaxed);
                    self.sync_status
                        .set_checkpoint_error(Some("checkpoint_lineage_persistence_failed"));
                    warn!("Versioned checkpoint sealing failed; ER deactivated: {error}");
                    false
                }
            };
        }
        let _bank_operation_guard = self.bank_operation_lock.lock().unwrap();
        let mut capture = self.checkpoint_capture.write().unwrap();
        if capture.completed.is_some() {
            return true;
        }
        let Some(session) = capture.session else {
            return false;
        };
        if capture.steps.is_empty() {
            return false;
        }
        match build_checkpoint_artifact_v1(session, self.bank().slot(), capture.steps.clone()) {
            Ok(artifact) => {
                capture.completed = Some(artifact);
                true
            }
            Err(error) => {
                warn!("Failed to seal partial checkpoint; ER deactivated: {error}");
                self.active.store(false, Ordering::Relaxed);
                false
            }
        }
    }

    pub(crate) fn consume_checkpoint_artifact_v1(&self, er_slot: Slot) -> bool {
        let mut capture = self.checkpoint_capture.write().unwrap();
        if capture
            .completed
            .as_ref()
            .is_none_or(|artifact| artifact.checkpoint.er_slot != er_slot)
        {
            return false;
        }
        capture.completed = None;
        capture.steps.clear();
        true
    }

    #[cfg(test)]
    pub(crate) fn install_checkpoint_artifact_v1(&self, artifact: CheckpointArtifactV1) {
        let mut capture = self.checkpoint_capture.write().unwrap();
        capture.session = Some(artifact.checkpoint.session);
        capture.completed = Some(artifact);
    }

    fn checkpoint_state_value(account: Pubkey, value: &AccountSharedData) -> StateAccountValueV1 {
        StateAccountValueV1 {
            account,
            owner: *value.owner(),
            lamports: value.lamports(),
            executable: value.executable(),
            rent_epoch: value.rent_epoch(),
            data_hash: hashv(&[value.data()]).to_bytes(),
        }
    }

    fn record_checkpoint_steps(
        &self,
        bank: &Bank,
        txs: &[VersionedTransaction],
        commit_results: &[TransactionCommitResult],
        account_snapshots: &[Option<TransactionAccountSnapshot>],
        replay_snapshots: &[Option<Vec<u8>>],
    ) {
        if self.lineage_store_v2().is_some() {
            return;
        }
        let Some(session) = *self.session_pda.read().unwrap() else {
            return;
        };
        let mut capture = self.checkpoint_capture.write().unwrap();
        if capture.session != Some(session) {
            let state_accounts = self
                .er_account_overlay
                .read()
                .unwrap()
                .iter()
                .filter(|(_, account)| account.lamports() > 0)
                .map(|(key, account)| (*key, Self::checkpoint_state_value(*key, account)))
                .collect();
            *capture = CheckpointCaptureV1 {
                session: Some(session),
                state_accounts,
                steps: Vec::with_capacity(CANONICAL_CHECKPOINT_STEPS_V1),
                completed: None,
            };
        }
        if capture.completed.is_some() {
            return;
        }

        for (((tx, commit_result), snapshot), replay_snapshot) in txs
            .iter()
            .zip(commit_results)
            .zip(account_snapshots)
            .zip(replay_snapshots)
        {
            if capture.steps.len() == CANONICAL_CHECKPOINT_STEPS_V1 {
                break;
            }
            let Ok(committed) = commit_result else {
                continue;
            };
            if committed.status.is_err() {
                continue;
            }
            let Some(snapshot) = snapshot else {
                continue;
            };
            let Ok(transaction) = bincode::serialize(tx) else {
                warn!("Failed to serialize committed ER transaction for checkpoint capture");
                continue;
            };
            for (key, pre_account, _, touched) in snapshot {
                if *touched && !Self::is_infrastructure_account(key) && pre_account.lamports() != 0
                {
                    capture
                        .state_accounts
                        .entry(*key)
                        .or_insert_with(|| Self::checkpoint_state_value(*key, pre_account));
                }
            }
            let pre_state_accounts = capture.state_accounts.values().copied().collect::<Vec<_>>();
            let Ok(pre_state_root) = state_root_v1(&pre_state_accounts) else {
                warn!("Failed to build pre-state root for checkpoint capture");
                return;
            };

            let step_index = capture.steps.len() as u32;
            let mut account_effects = snapshot
                .iter()
                .filter(|(key, _, _, touched)| *touched && !Self::is_infrastructure_account(key))
                .map(|(key, _, post_account, _)| CheckpointAccountEffectV1 {
                    step_index,
                    value: Self::checkpoint_state_value(*key, post_account),
                    deleted: post_account.lamports() == 0,
                })
                .collect::<Vec<_>>();
            account_effects.sort_unstable_by_key(|effect| effect.value.account);
            account_effects.dedup_by_key(|effect| effect.value.account);

            for effect in &account_effects {
                if effect.deleted {
                    capture.state_accounts.remove(&effect.value.account);
                } else {
                    capture
                        .state_accounts
                        .insert(effect.value.account, effect.value);
                }
            }
            let post_state_accounts = capture.state_accounts.values().copied().collect::<Vec<_>>();
            let Ok(post_state_root) = state_root_v1(&post_state_accounts) else {
                warn!("Failed to build post-state root for checkpoint capture");
                return;
            };

            let mut readonly_l1_values = snapshot
                .iter()
                .filter(|(_, _, _, touched)| !*touched)
                .map(|(key, _, post_account, _)| ReadonlyL1ValueV1 {
                    account: *key,
                    owner: *post_account.owner(),
                    lamports: post_account.lamports(),
                    data_hash: hashv(&[post_account.data()]).to_bytes(),
                    observed_l1_slot: self.sync_status.latest_l1_slot(),
                })
                .collect::<Vec<_>>();
            readonly_l1_values.sort_unstable_by_key(|value| value.account);
            readonly_l1_values.dedup_by_key(|value| value.account);

            let transaction_effect = CheckpointTransactionEffectV1 {
                version: CHECKPOINT_FORMAT_VERSION_V1,
                step_index,
                transaction_hash: hashv(&[&transaction]).to_bytes(),
                executed_units: committed.executed_units,
                account_effects: account_effects.clone(),
            };
            let Ok(transaction_effect) = borsh::to_vec(&transaction_effect) else {
                warn!("Failed to serialize ER transaction effect for checkpoint capture");
                continue;
            };
            let settlement_effects = account_effects
                .iter()
                .filter_map(|effect| borsh::to_vec(effect).ok())
                .collect();
            let replay_accounts = snapshot
                .iter()
                .enumerate()
                .filter_map(
                    |(transaction_index, (key, pre_account, post_account, touched))| {
                        Some(ErReplayAccountSnapshot {
                            transaction_index: u32::try_from(transaction_index).ok()?,
                            key: *key,
                            pre_account: pre_account.clone(),
                            post_account: post_account.clone(),
                            touched: *touched,
                        })
                    },
                )
                .collect();
            let replay_capture = ErReplayCapture {
                reexecution_snapshot: replay_snapshot.clone(),
                accounts: replay_accounts,
                loaded_accounts_data_size: u64::from(
                    committed.loaded_account_stats.loaded_accounts_data_size,
                ),
                transaction_fee: committed.fee_details.transaction_fee(),
                prioritization_fee: committed.fee_details.prioritization_fee(),
            };
            if tx.signatures.first().is_none_or(|signature| {
                !self
                    .er_history_store
                    .record_replay_capture(*signature, replay_capture)
            }) {
                warn!("Failed to retain committed ER replay capture");
            }

            capture.steps.push(CheckpointStepInputV1 {
                step_index,
                transaction,
                transaction_effect,
                pre_state_accounts,
                post_state_accounts,
                pre_state_root,
                post_state_root,
                readonly_l1_values,
                settlement_effects,
            });
        }

        if capture.steps.len() == CANONICAL_CHECKPOINT_STEPS_V1 {
            match build_checkpoint_artifact_v1(session, bank.slot(), capture.steps.clone()) {
                Ok(artifact) => capture.completed = Some(artifact),
                Err(err) => warn!("Failed to seal runtime checkpoint artifact: {err}"),
            }
        }
    }

    /// Check if a transaction only writes to allowed accounts.
    /// Returns `true` if the transaction is allowed, `false` if it
    /// touches non-delegated writable accounts.
    #[cfg(test)]
    fn is_transaction_allowed_on_bank(
        bank: &Bank,
        tx: &VersionedTransaction,
        delegated_accounts: &HashSet<Pubkey>,
        touched_accounts: &HashSet<Pubkey>,
    ) -> bool {
        Self::is_transaction_allowed_on_bank_with_policy(
            bank,
            tx,
            delegated_accounts,
            touched_accounts,
            false,
        )
    }

    fn is_transaction_allowed_on_bank_with_policy(
        bank: &Bank,
        tx: &VersionedTransaction,
        delegated_accounts: &HashSet<Pubkey>,
        touched_accounts: &HashSet<Pubkey>,
        enforce_account_access: bool,
    ) -> bool {
        if !enforce_account_access && delegated_accounts.is_empty() {
            return true;
        }

        let loaded_addresses = match Self::load_transaction_addresses(bank, tx) {
            Some(loaded_addresses) => loaded_addresses,
            None => return false,
        };

        let message = &tx.message;
        let static_keys = message.static_account_keys();

        for (i, key) in static_keys.iter().enumerate() {
            if message.is_maybe_writable_with_reserved_addresses(
                i,
                Some(bank.get_reserved_account_keys()),
            ) && !Self::is_allowed_writable_on_bank(
                bank,
                key,
                delegated_accounts,
                touched_accounts,
            ) {
                return false;
            }
        }

        if !loaded_addresses.writable.iter().all(|key| {
            Self::is_allowed_writable_on_bank(bank, key, delegated_accounts, touched_accounts)
        }) {
            return false;
        }

        true
    }

    fn transaction_writes_frozen_account(
        bank: &Bank,
        tx: &VersionedTransaction,
        frozen_accounts: &HashSet<Pubkey>,
    ) -> bool {
        if frozen_accounts.is_empty() {
            return false;
        }
        let Some(loaded_addresses) = Self::load_transaction_addresses(bank, tx) else {
            return true;
        };
        let message = &tx.message;
        message
            .static_account_keys()
            .iter()
            .enumerate()
            .any(|(index, key)| {
                message.is_maybe_writable_with_reserved_addresses(
                    index,
                    Some(bank.get_reserved_account_keys()),
                ) && frozen_accounts.contains(key)
            })
            || loaded_addresses
                .writable
                .iter()
                .any(|key| frozen_accounts.contains(key))
    }

    fn is_allowed_writable_on_bank(
        bank: &Bank,
        key: &Pubkey,
        delegated_accounts: &HashSet<Pubkey>,
        touched_accounts: &HashSet<Pubkey>,
    ) -> bool {
        // Always allow native programs and sysvars
        if system_program::check_id(key)
            || sysvar::check_id(key)
            || bpf_loader::check_id(key)
            || bpf_loader_upgradeable::check_id(key)
        {
            return true;
        }

        // Allow delegated accounts and ER bridge accounts materialized by
        // deposit/withdrawal setup.
        if delegated_accounts.contains(key) || touched_accounts.contains(key) {
            return true;
        }

        // Allow new accounts (not on L1) to be created
        // The bank read will walk ancestors — if the account
        // doesn't exist anywhere, it's a new account.
        if bank.get_account(key).is_none() {
            return true;
        }

        false
    }
}

impl TransactionClient for EphemeralTransactionClient {
    fn send_transactions_in_batch(
        &self,
        wire_transactions: Vec<Vec<u8>>,
        _stats: &SendTransactionServiceStats,
    ) {
        self.send_transactions_with_deposit_context(wire_transactions, None);
    }
}

impl EphemeralTransactionClient {
    pub(super) fn send_token_deposit_transaction(
        &self,
        wire: Vec<u8>,
        account: Pubkey,
        payer: Pubkey,
        cursor: Pubkey,
    ) {
        self.send_transactions_with_deposit_context(
            vec![wire],
            Some(TokenDepositContext {
                account,
                payer,
                cursor,
                ingress: None,
            }),
        );
    }

    #[cfg(feature = "checkpoint-continuity-v2")]
    pub(super) fn send_token_ingress_transaction(
        &self,
        wire: Vec<u8>,
        account: Pubkey,
        payer: Pubkey,
        cursor: Pubkey,
        record: northstar_zk_types::continuity::IngressRecordV2,
    ) -> bool {
        if self.lineage_store_v2().is_none() {
            return false;
        }
        self.send_transactions_with_deposit_context(
            vec![wire],
            Some(TokenDepositContext {
                account,
                payer,
                cursor,
                ingress: Some(record),
            }),
        );
        self.lineage_store_v2().is_some_and(|store| {
            store.lock().unwrap().working_state().is_ok_and(|state| {
                state.ingress_count() == record.sequence && state.ingress_root() == record.root
            })
        })
    }

    fn send_transactions_with_deposit_context(
        &self,
        wire_transactions: Vec<Vec<u8>>,
        deposit_context: Option<TokenDepositContext>,
    ) {
        // Sonic: Reject all transactions when ephemeral rollup session is not active
        if !self.active.load(Ordering::Relaxed) {
            warn!(
                "Ephemeral rollup not active, rejecting {} transaction(s)",
                wire_transactions.len()
            );
            return;
        }
        #[cfg(feature = "vrf-candidate-capture")]
        if let Some(sink) = self.candidate_capture.read().unwrap().as_ref() {
            for wire in &wire_transactions {
                sink.observe_wire(wire);
            }
        }
        let txs: Vec<VersionedTransaction> = wire_transactions
            .into_iter()
            .filter_map(|wire_tx| match bincode::deserialize(&wire_tx) {
                Ok(tx) => Some(tx),
                Err(e) => {
                    warn!("Failed to deserialize tx: {e}");
                    None
                }
            })
            .collect();

        if txs.is_empty() {
            return;
        }

        let _bank_operation_guard = self.bank_operation_lock.lock().unwrap();
        let ingress = deposit_context.and_then(|context| context.ingress);
        if self.lineage_store_v2().is_some() && deposit_context.is_some() && ingress.is_none() {
            warn!("Versioned token credit requires an authenticated input record");
            return;
        }
        let bank = self.bank();
        let capacity_blocked = self.lineage_store_v2().is_some_and(|store| {
            txs.len() > crate::checkpoint_v2::MAX_CHECKPOINT_TRANSITIONS_V2
                || txs.len() > store.lock().unwrap().admission_capacity(bank.slot())
        });
        if (ingress.is_none() && self.checkpoint_awaits_settlement()) || capacity_blocked {
            warn!("ER transaction rejected: canonical checkpoint awaits settlement");
            return;
        }
        if deposit_context.is_none() {
            for transaction in &txs {
                let frozen = self.frozen_accounts.read().unwrap().clone();
                if Self::transaction_writes_frozen_account(&bank, transaction, &frozen)
                    || self.has_processed_signature(transaction)
                {
                    continue;
                }
                if let Err(error) = self.recover_l1_delegations(&bank, transaction) {
                    self.active.store(false, Ordering::Relaxed);
                    warn!("Failed to persist recovered L1 delegation: {error}");
                    return;
                }
            }
        }
        let delegated_accounts = self.delegated_accounts.read().unwrap().clone();
        let mut frozen_accounts = self.frozen_accounts.read().unwrap().clone();
        if let Some(context) = deposit_context {
            if context.ingress.is_none() {
                frozen_accounts.remove(&context.account);
            }
            self.touched_accounts.write().unwrap().insert(context.payer);
        }
        let mut touched_accounts = self.touched_accounts.read().unwrap().clone();
        if let Some(context) = deposit_context {
            touched_accounts.insert(context.cursor);
        }
        let enforce_account_access = self.session_pda.read().unwrap().is_some();
        let txs: Vec<_> = txs
            .into_iter()
            .filter(|tx| {
                if Self::transaction_writes_frozen_account(&bank, tx, &frozen_accounts) {
                    warn!("ER transaction rejected: writes to account pending undelegation");
                    return false;
                }
                if enforce_account_access && self.has_processed_signature(tx) {
                    warn!(
                        "ER transaction already processed: sig={}",
                        tx.signatures
                            .first()
                            .map(|signature| signature.to_string())
                            .unwrap_or_default()
                    );
                    return false;
                }
                let allowed = Self::is_transaction_allowed_on_bank_with_policy(
                    &bank,
                    tx,
                    &delegated_accounts,
                    &touched_accounts,
                    enforce_account_access,
                );
                if !allowed {
                    warn!(
                        "Transaction rejected: writes to non-delegated accounts. sig={}",
                        tx.signatures
                            .first()
                            .map(|s| s.to_string())
                            .unwrap_or_default(),
                    );
                }
                allowed
            })
            .collect();

        if txs.is_empty() {
            return;
        }

        let writable_accounts = Self::writable_accounts_for_batch(&bank, &txs);
        let rotate_after_batch = Self::batch_uses_upgradeable_loader(&txs);
        if rotate_after_batch {
            self.evict_loader_writes_from_program_cache(&bank, &writable_accounts);
        }

        Self::zero_untouched_writable_accounts_for_batch_with_policy(
            &bank,
            &txs,
            &self.touched_accounts,
            &delegated_accounts,
            enforce_account_access,
        );

        let executed = if ingress.is_some() {
            self.execute_transactions_with_ingress(&bank, txs.clone(), ingress)
        } else {
            self.execute_transactions(&bank, txs.clone())
        };
        if let Err(e) = executed {
            warn!("ER tx batch execution failed: {e}");
        }

        self.capture_overlay_accounts(&bank, &writable_accounts);
        // Mark writable accounts as touched even on failure, since fee payers may be debited.
        Self::mark_writable_as_touched_for_batch(&bank, &txs, &self.touched_accounts);
        if let Err(err) = self.persist_unsettled_updates(&bank, &writable_accounts, &txs) {
            self.active.store(false, Ordering::Relaxed);
            warn!("Failed to persist committed ER transaction batch; deactivating ER: {err}");
            return;
        }
        if rotate_after_batch {
            self.evict_loader_writes_from_program_cache(&bank, &writable_accounts);
            self.freeze_and_rotate_bank(&bank);
        } else {
            self.publish_processed_slot(&bank);
        }
    }
}

impl EphemeralTransactionClient {
    fn capture_overlay_accounts(&self, bank: &Bank, writable_accounts: &HashSet<Pubkey>) {
        if writable_accounts.is_empty() {
            return;
        }

        let overlay_updates = writable_accounts
            .iter()
            .map(|key| (*key, bank.get_account(key).unwrap_or_default()))
            .collect::<Vec<_>>();
        self.er_account_overlay
            .write()
            .unwrap()
            .extend(overlay_updates);
    }

    fn persist_unsettled_updates(
        &self,
        bank: &Bank,
        writable_accounts: &HashSet<Pubkey>,
        txs: &[VersionedTransaction],
    ) -> std::io::Result<()> {
        let accounts = writable_accounts
            .iter()
            .map(|key| (*key, bank.get_account(key).unwrap_or_default()))
            .collect::<Vec<_>>();
        let touched_accounts = writable_accounts.iter().copied().collect::<Vec<_>>();
        let payout_events = self.withdrawal_payout_events.read().unwrap().clone();
        let token_payout_events = self.token_withdrawal_payout_events.read().unwrap().clone();
        let processed = self.processed_signatures.read().unwrap();
        let processed_signatures = txs
            .iter()
            .filter_map(|tx| {
                let signature = tx.signatures.first()?;
                processed.get(signature).map(|slot| (*signature, *slot))
            })
            .collect::<Vec<_>>();
        drop(processed);
        self.unsettled_state_store.append_update(
            &accounts,
            &touched_accounts,
            Some(&payout_events),
            Some(&token_payout_events),
            &processed_signatures,
        )
    }

    fn publish_processed_slot(&self, bank: &Bank) {
        let current_slots = self
            .block_commitment_cache
            .read()
            .unwrap()
            .commitment_slots();
        *self.block_commitment_cache.write().unwrap() = BlockCommitmentCache::new(
            HashMap::new(),
            0,
            CommitmentSlots {
                slot: bank.slot(),
                ..current_slots
            },
        );
    }

    fn evict_loader_writes_from_program_cache(
        &self,
        bank: &Bank,
        writable_accounts: &HashSet<Pubkey>,
    ) {
        if writable_accounts.is_empty() {
            return;
        }
        debug!("ER loader tx: evicting writable accounts from ProgramCache: {writable_accounts:?}");
        bank.remove_programs_from_cache(writable_accounts.iter().copied());
    }

    fn freeze_and_rotate_bank(&self, bank: &Arc<Bank>) {
        let current_slot = bank.slot();
        let next_slot = current_slot.saturating_add(1);
        let fee_structure = bank.fee_structure().clone();
        let max_processing_age = bank.max_processing_age();

        debug!("ER state update: freezing slot {current_slot} and rotating to slot {next_slot}");
        bank.freeze();
        self.er_history_store.finalize_slot(bank);

        let mut next_bank =
            Bank::new_from_parent_ephemeral(Arc::clone(bank), SlotLeader::default(), next_slot);
        next_bank.configure_er(&fee_structure, max_processing_age);

        {
            let mut bank_forks = self.bank_forks.write().unwrap();
            bank_forks.insert_ephemeral(next_bank);

            if bank
                .parent()
                .is_some_and(|parent| parent.slot() >= (1u64 << 40))
            {
                bank.disconnect_from_parent();
            }

            drop(bank_forks.set_root_ephemeral(current_slot));

            *self.block_commitment_cache.write().unwrap() = BlockCommitmentCache::new(
                HashMap::new(),
                0,
                CommitmentSlots {
                    slot: current_slot,
                    root: current_slot,
                    highest_confirmed_slot: current_slot,
                    highest_super_majority_root: current_slot,
                },
            );

            if let Some(subscriptions) = self.rpc_subscriptions.read().unwrap().as_ref() {
                subscriptions.notify_slot(next_slot, current_slot, next_slot);
                subscriptions.notify_roots(vec![next_slot]);
            }
        }
    }

    fn batch_uses_upgradeable_loader(txs: &[VersionedTransaction]) -> bool {
        txs.iter().any(|tx| {
            tx.message.instructions().iter().any(|ix| {
                tx.message
                    .static_account_keys()
                    .get(ix.program_id_index as usize)
                    .is_some_and(bpf_loader_upgradeable::check_id)
            })
        })
    }

    #[cfg(feature = "vrf-candidate-capture")]
    pub(crate) fn set_candidate_capture(
        &self,
        sink: Arc<crate::vrf_candidate_capture::CandidateCaptureSink>,
    ) {
        *self.candidate_capture.write().unwrap() = Some(sink);
    }

    fn execute_transactions(
        &self,
        bank: &Bank,
        txs: Vec<VersionedTransaction>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.execute_transactions_with_ingress(bank, txs, None)
    }

    fn execute_transactions_with_ingress(
        &self,
        bank: &Bank,
        txs: Vec<VersionedTransaction>,
        ingress: Option<northstar_zk_types::continuity::IngressRecordV2>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        #[cfg(not(feature = "checkpoint-continuity-v2"))]
        let _ = ingress;
        let tx_sigs = txs
            .iter()
            .map(|tx| {
                tx.signatures
                    .first()
                    .map(|sig| sig.to_string())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        if log::log_enabled!(log::Level::Trace) {
            let tx_programs = txs
                .iter()
                .map(|tx| {
                    tx.message
                        .instructions()
                        .iter()
                        .filter_map(|ix| {
                            tx.message
                                .static_account_keys()
                                .get(ix.program_id_index as usize)
                        })
                        .map(|program_id| program_id.to_string())
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            trace!(
                "ER tx batch executing: slot={}, count={}, sigs={tx_sigs:?}, \
                 programs={tx_programs:?}",
                bank.slot(),
                txs.len(),
            );
        } else {
            debug!(
                "ER tx batch executing: slot={}, count={}, sigs={tx_sigs:?}",
                bank.slot(),
                txs.len(),
            );
        }

        let (valid_txs, expired_txs): (Vec<_>, Vec<_>) = txs.into_iter().partition(|tx| {
            let recent_blockhash = tx.message.recent_blockhash();
            bank.get_hash_age(recent_blockhash)
                .is_some_and(|age| age <= self.transaction_max_age as u64)
        });

        for tx in expired_txs {
            self.record_failed_transaction(
                bank,
                tx,
                solana_transaction::TransactionError::BlockhashNotFound,
            );
        }

        if valid_txs.is_empty() {
            return Err(solana_transaction::TransactionError::BlockhashNotFound.into());
        }

        let txs = valid_txs;

        let batch = match bank.prepare_entry_batch(txs.clone()) {
            Ok(batch) => batch,
            Err(e) => {
                warn!("ER tx batch preparation failed: {e}; sigs={tx_sigs:?}");
                // Record each failed transaction so callers can discover the error
                // via getSignatureStatuses / getTransaction instead of getting null.
                for tx in &txs {
                    self.record_failed_transaction(bank, tx.clone(), e.clone());
                }
                return Err(e.into());
            }
        };
        #[cfg(feature = "vrf-candidate-capture")]
        let mut candidate_capture =
            self.candidate_capture
                .read()
                .unwrap()
                .as_ref()
                .and_then(|sink| {
                    let mut state_keys = self.touched_accounts.read().unwrap().clone();
                    state_keys.extend(self.delegated_accounts.read().unwrap().iter().copied());
                    state_keys.extend(Self::writable_accounts_for_batch(bank, &txs));
                    sink.begin(
                        bank,
                        &txs,
                        self.transaction_max_age,
                        state_keys.into_iter().collect(),
                    )
                });
        let replay_snapshots = txs
            .iter()
            .map(|tx| {
                self.session_pda
                    .read()
                    .unwrap()
                    .and_then(|_| bank.er_replay_snapshot(tx))
            })
            .collect::<Vec<_>>();
        let mut account_snapshots = Vec::new();
        let (commit_results, balance_collector) = bank
            .load_execute_and_commit_transactions_with_pre_commit_callback(
                &batch,
                Self::history_recording_config(),
                &mut ExecuteTimings::default(),
                None,
                |processing_results| {
                    #[cfg(feature = "vrf-candidate-capture")]
                    if let (Some(capture), Some(executed)) = (
                        candidate_capture.as_mut(),
                        processing_results
                            .first()
                            .and_then(|result| result.as_ref().ok())
                            .and_then(|result| result.executed_transaction()),
                    ) {
                        capture.observe_before_commit(bank, executed);
                    }
                    account_snapshots = processing_results
                        .iter()
                        .map(|result| {
                            let executed = result.as_ref().ok()?.executed_transaction()?;
                            Some(
                                executed
                                    .loaded_transaction
                                    .accounts
                                    .iter()
                                    .zip(executed.loaded_transaction.touched_flags.iter())
                                    .map(|((key, post_account), touched)| {
                                        (
                                            *key,
                                            bank.get_account(key).unwrap_or_default(),
                                            post_account.clone(),
                                            *touched,
                                        )
                                    })
                                    .collect(),
                            )
                        })
                        .collect();
                    #[cfg(feature = "checkpoint-continuity-v2")]
                    self.record_v2_before_commit(
                        bank,
                        &txs,
                        processing_results,
                        &replay_snapshots,
                        ingress,
                    )?;
                    Ok(())
                },
            )?;
        #[cfg(feature = "vrf-candidate-capture")]
        if let Some(capture) = candidate_capture {
            capture.finish(bank, commit_results.first());
        }
        self.record_processed_signatures(bank, &txs, &commit_results);
        self.record_transaction_history_for_batch(bank, &txs, &commit_results, balance_collector);
        self.record_checkpoint_steps(
            bank,
            &txs,
            &commit_results,
            &account_snapshots,
            &replay_snapshots,
        );
        self.record_withdrawal_payout_events_for_batch(bank, &txs, &commit_results);
        self.record_token_withdrawal_payout_events_for_batch(bank, &txs, &commit_results);
        #[cfg(feature = "checkpoint-continuity-v2")]
        self.refresh_v2_payout_cache()?;
        self.notify_transaction_subscribers(bank, &txs);

        for (tx_idx, result) in commit_results.iter().enumerate() {
            if let Err(e) = result {
                warn!(
                    "ER tx failed: index={tx_idx}, sig={}, err={e}",
                    tx_sigs.get(tx_idx).map(String::as_str).unwrap_or_default()
                );
            }
        }

        Ok(())
    }

    fn record_withdrawal_payout_events_for_batch(
        &self,
        bank: &Bank,
        txs: &[VersionedTransaction],
        commit_results: &[TransactionCommitResult],
    ) {
        if self.lineage_store_v2().is_some() {
            return;
        }
        if self.session_pda.read().unwrap().is_none() {
            return;
        }
        let mut events = Vec::new();
        let mut cumulative_by_source = self.withdrawal_payout_events.read().unwrap().iter().fold(
            HashMap::new(),
            |mut cumulative, event| {
                cumulative
                    .entry(event.er_source)
                    .and_modify(|value: &mut u64| *value = (*value).max(event.cumulative_withdrawn))
                    .or_insert(event.cumulative_withdrawn);
                cumulative
            },
        );

        for (tx, commit_result) in txs.iter().zip(commit_results) {
            let Ok(committed_tx) = commit_result else {
                continue;
            };
            if committed_tx.status.is_err() {
                continue;
            }
            let loaded_addresses = Self::load_transaction_addresses(bank, tx).unwrap_or_default();
            let account_keys = Self::full_account_keys(tx, &loaded_addresses);
            let Some(signature) = tx.signatures.first().copied() else {
                continue;
            };

            for (outer_ix_index, ix) in tx.message.instructions().iter().enumerate() {
                let Some(program_id) = account_keys.get(ix.program_id_index as usize) else {
                    continue;
                };
                if program_id != &self.portal_program_id
                    || ix.data.len() != 9
                    || ix.data[0] != 13
                    || ix.accounts.len() < 5
                {
                    continue;
                }
                let lamports = u64::from_le_bytes(ix.data[1..].try_into().unwrap());
                if lamports == 0 {
                    continue;
                }
                let (
                    Some(er_source),
                    Some(l1_recipient),
                    Some(withdrawal_sink),
                    Some(system),
                    Some(clock),
                ) = (
                    account_keys.get(ix.accounts[0] as usize),
                    account_keys.get(ix.accounts[1] as usize),
                    account_keys.get(ix.accounts[2] as usize),
                    account_keys.get(ix.accounts[3] as usize),
                    account_keys.get(ix.accounts[4] as usize),
                )
                else {
                    continue;
                };
                if !tx.message.is_signer(ix.accounts[0] as usize)
                    || withdrawal_sink != &crate::WITHDRAWAL_SINK
                    || !system_program::check_id(system)
                    || clock != &sysvar::clock::id()
                {
                    continue;
                }
                let transferred_to_sink = committed_tx
                    .inner_instructions
                    .as_ref()
                    .and_then(|instructions| instructions.get(outer_ix_index))
                    .is_some_and(|instructions| {
                        instructions.iter().any(|inner| {
                            let ix = &inner.instruction;
                            let Some(program_id) = account_keys.get(ix.program_id_index as usize)
                            else {
                                return false;
                            };
                            if !system_program::check_id(program_id) || ix.accounts.len() < 2 {
                                return false;
                            }
                            Self::system_transfer_lamports(&ix.data) == Some(lamports)
                                && account_keys.get(ix.accounts[0] as usize) == Some(er_source)
                                && account_keys.get(ix.accounts[1] as usize)
                                    == Some(withdrawal_sink)
                        })
                    });
                if !transferred_to_sink {
                    warn!(
                        "ignoring ER StartWithdrawal without matching system transfer: \
                         sig={signature}"
                    );
                    continue;
                }

                debug!(
                    "recorded ER SOL withdrawal payout event: sig={}, er_source={}, \
                     l1_recipient={}, lamports={}, er_slot={}",
                    signature,
                    er_source,
                    l1_recipient,
                    lamports,
                    bank.slot()
                );
                let l1_withdrawn = self.l1_receipt_withdrawn(bank, er_source);
                let cumulative = cumulative_by_source
                    .entry(*er_source)
                    .or_insert(l1_withdrawn);
                *cumulative = (*cumulative).max(l1_withdrawn);
                let Some(cumulative_withdrawn) = cumulative.checked_add(lamports) else {
                    warn!("withdrawal payout counter overflow for {er_source}");
                    continue;
                };
                *cumulative = cumulative_withdrawn;
                events.push(WithdrawalPayoutEvent {
                    er_source: *er_source,
                    l1_recipient: *l1_recipient,
                    lamports,
                    cumulative_withdrawn,
                    signature,
                    er_slot: bank.slot(),
                });
            }
        }

        if !events.is_empty() {
            self.withdrawal_payout_events
                .write()
                .unwrap()
                .extend(events);
        }
    }

    fn l1_receipt_withdrawn(&self, bank: &Bank, er_source: &Pubkey) -> u64 {
        let Some(session_pda) = *self.session_pda.read().unwrap() else {
            return 0;
        };
        let (receipt_pda, _) = northstar_portal::find_deposit_receipt_pda(
            &self.portal_program_id,
            &session_pda,
            er_source,
        );
        let Some(account) = bank.get_account(&receipt_pda) else {
            return 0;
        };
        let Some(crate::portal_state::PortalAccount::DepositReceipt(receipt)) =
            crate::portal_state::try_parse_raw_portal_account(account.data())
        else {
            return 0;
        };
        receipt.withdrawn
    }

    fn record_token_withdrawal_payout_events_for_batch(
        &self,
        bank: &Bank,
        txs: &[VersionedTransaction],
        commit_results: &[TransactionCommitResult],
    ) {
        if self.lineage_store_v2().is_some() {
            return;
        }
        if self.session_pda.read().unwrap().is_none() {
            return;
        }
        let mut events = Vec::new();
        for (tx, commit_result) in txs.iter().zip(commit_results) {
            let Ok(committed_tx) = commit_result else {
                continue;
            };
            if committed_tx.status.is_err() {
                continue;
            }
            let loaded_addresses = Self::load_transaction_addresses(bank, tx).unwrap_or_default();
            let account_keys = Self::full_account_keys(tx, &loaded_addresses);
            let Some(signature) = tx.signatures.first().copied() else {
                continue;
            };
            for ix in tx.message.instructions() {
                let Some(program_id) = account_keys.get(ix.program_id_index as usize) else {
                    continue;
                };
                let Ok(instruction) = borsh::from_slice::<
                    northstar_token_bridge::instruction::TokenBridgeInstruction,
                >(&ix.data) else {
                    continue;
                };
                let northstar_token_bridge::instruction::TokenBridgeInstruction::StartWithdrawal {
                    amount,
                    decimals,
                } = instruction
                else {
                    continue;
                };
                if amount == 0 || ix.accounts.len() < 6 {
                    continue;
                }
                let (
                    Some(_owner),
                    Some(er_token_account),
                    Some(session_bridge),
                    Some(portal),
                    Some(destination),
                    Some(_token_program),
                ) = (
                    account_keys.get(ix.accounts[0] as usize),
                    account_keys.get(ix.accounts[1] as usize),
                    account_keys.get(ix.accounts[2] as usize),
                    account_keys.get(ix.accounts[3] as usize),
                    account_keys.get(ix.accounts[4] as usize),
                    account_keys.get(ix.accounts[5] as usize),
                )
                else {
                    continue;
                };
                if !tx.message.is_signer(ix.accounts[0] as usize)
                    || portal != &self.portal_program_id
                {
                    continue;
                }
                debug!(
                    "Recorded ER token withdrawal payout: bridge={}, account={}, destination={}, \
                     amount={}",
                    program_id, er_token_account, destination, amount
                );
                events.push(TokenWithdrawalPayoutEvent {
                    bridge_program: *program_id,
                    session_bridge: *session_bridge,
                    er_token_account: *er_token_account,
                    l1_destination_token_account: *destination,
                    amount,
                    decimals,
                    signature,
                    er_slot: bank.slot(),
                });
            }
        }
        if !events.is_empty() {
            let mut payout_events = self.token_withdrawal_payout_events.write().unwrap();
            payout_events.extend(events);
            if payout_events.len() > 10_000 {
                let dropped = payout_events.len() - 10_000;
                payout_events.drain(..dropped);
            }
        }
    }

    fn system_transfer_lamports(data: &[u8]) -> Option<u64> {
        if data.len() != 12 || u32::from_le_bytes(data[0..4].try_into().ok()?) != 2 {
            return None;
        }
        Some(u64::from_le_bytes(data[4..12].try_into().ok()?))
    }

    fn full_account_keys(tx: &VersionedTransaction, loaded: &LoadedAddresses) -> Vec<Pubkey> {
        let mut account_keys = tx.message.static_account_keys().to_vec();
        account_keys.extend(loaded.writable.iter().copied());
        account_keys.extend(loaded.readonly.iter().copied());
        account_keys
    }

    /// Record a transaction that failed before it could even be prepared
    /// (e.g. expired blockhash, sanitization error). Without this, callers
    /// who received the signature from `sendTransaction` would get `null`
    /// from `getSignatureStatuses` / `getTransaction` with no way to know
    /// what happened.
    fn record_failed_transaction(
        &self,
        bank: &Bank,
        tx: VersionedTransaction,
        err: solana_transaction::TransactionError,
    ) {
        let loaded_addresses = Self::load_transaction_addresses(bank, &tx).unwrap_or_default();
        let meta = TransactionStatusMeta {
            status: Err(err),
            fee: 0,
            pre_balances: vec![],
            post_balances: vec![],
            inner_instructions: None,
            log_messages: None,
            pre_token_balances: Some(vec![]),
            post_token_balances: Some(vec![]),
            rewards: Some(vec![]),
            loaded_addresses,
            return_data: None,
            compute_units_consumed: Some(0),
            cost_units: None,
        };

        let _ = self.er_history_store.record_transaction(
            bank,
            VersionedTransactionWithStatusMeta {
                transaction: tx,
                meta,
            },
        );
    }

    fn notify_transaction_subscribers(&self, bank: &Bank, txs: &[VersionedTransaction]) {
        let Some(rpc_subscriptions) = self.rpc_subscriptions.read().unwrap().clone() else {
            return;
        };
        let slot = bank.slot();
        let signatures = txs
            .iter()
            .flat_map(|tx| tx.signatures.iter().copied())
            .collect();
        rpc_subscriptions.notify_signatures_received((slot, signatures));
        rpc_subscriptions.notify_subscribers(CommitmentSlots {
            slot,
            root: slot,
            highest_confirmed_slot: slot,
            highest_super_majority_root: slot,
        });
        // Sonic: confirmed subscriptions are tracked on the gossip watcher path.
        rpc_subscriptions.notify_gossip_subscribers(slot);
    }

    fn history_recording_config() -> ExecutionRecordingConfig {
        ExecutionRecordingConfig {
            enable_cpi_recording: true,
            enable_log_recording: true,
            enable_return_data_recording: true,
            enable_transaction_balance_recording: true,
        }
    }

    fn load_transaction_addresses(
        bank: &Bank,
        tx: &VersionedTransaction,
    ) -> Option<LoadedAddresses> {
        match &tx.message {
            VersionedMessage::Legacy(_) => Some(LoadedAddresses::default()),
            VersionedMessage::V0(message) => {
                match bank.load_addresses(&message.address_table_lookups) {
                    Ok(loaded_addresses) => Some(loaded_addresses),
                    Err(err) => {
                        warn!(
                            "Failed to resolve ALT addresses, sig={}: {err}",
                            tx.signatures
                                .first()
                                .map(|signature| signature.to_string())
                                .unwrap_or_default()
                        );
                        None
                    }
                }
            }
            // Sonic: V1 currently has no ALT lookups on the ER history path; if
            // that changes, mirror the V0 load_addresses path before recording meta.
            VersionedMessage::V1(_) => Some(LoadedAddresses::default()),
        }
    }

    fn record_transaction_history_for_batch(
        &self,
        bank: &Bank,
        txs: &[VersionedTransaction],
        commit_results: &[TransactionCommitResult],
        balance_collector: Option<BalanceCollector>,
    ) {
        let (balances, token_balances) =
            compile_collected_balances(balance_collector.unwrap_or_default());

        for (tx_idx, (tx, commit_result)) in txs.iter().zip(commit_results).enumerate() {
            let Ok(committed_tx) = commit_result else {
                // Record failed transactions so callers can discover the error
                // instead of getting a null signature status.
                let err = commit_result.clone().unwrap_err();
                let loaded_addresses =
                    Self::load_transaction_addresses(bank, tx).unwrap_or_default();
                let meta = TransactionStatusMeta {
                    status: Err(err),
                    fee: 0,
                    pre_balances: vec![],
                    post_balances: vec![],
                    inner_instructions: None,
                    log_messages: None,
                    pre_token_balances: Some(vec![]),
                    post_token_balances: Some(vec![]),
                    rewards: Some(vec![]),
                    loaded_addresses,
                    return_data: None,
                    compute_units_consumed: Some(0),
                    cost_units: None,
                };
                let _ = self.er_history_store.record_transaction(
                    bank,
                    VersionedTransactionWithStatusMeta {
                        transaction: tx.clone(),
                        meta,
                    },
                );
                continue;
            };

            let pre_balances = balances
                .pre_balances
                .get(tx_idx)
                .cloned()
                .unwrap_or_default();
            let post_balances = balances
                .post_balances
                .get(tx_idx)
                .cloned()
                .unwrap_or_default();
            let pre_token_balances = token_balances
                .pre_token_balances
                .get(tx_idx)
                .cloned()
                .unwrap_or_default();
            let post_token_balances = token_balances
                .post_token_balances
                .get(tx_idx)
                .cloned()
                .unwrap_or_default();

            let loaded_addresses = Self::load_transaction_addresses(bank, tx).unwrap_or_default();
            let meta = TransactionStatusMeta {
                status: committed_tx.status.clone(),
                fee: committed_tx.fee_details.total_fee(),
                pre_balances,
                post_balances,
                inner_instructions: committed_tx
                    .inner_instructions
                    .clone()
                    .map(|inner| map_inner_instructions(inner).collect()),
                log_messages: committed_tx.log_messages.clone(),
                pre_token_balances: Some(pre_token_balances),
                post_token_balances: Some(post_token_balances),
                rewards: Some(vec![]),
                loaded_addresses,
                return_data: committed_tx.return_data.clone(),
                compute_units_consumed: Some(committed_tx.executed_units),
                cost_units: None,
            };

            let _ = self.er_history_store.record_transaction(
                bank,
                VersionedTransactionWithStatusMeta {
                    transaction: tx.clone(),
                    meta,
                },
            );
        }
    }

    /// Check if a key is an infrastructure account (system program, sysvars, etc.)
    fn is_infrastructure_account(key: &Pubkey) -> bool {
        agave_reserved_account_keys::ReservedAccountKeys::all_keys_iter()
            .any(|reserved| reserved == key)
    }

    /// Zero the balance of untouched writable accounts before transaction execution.
    /// This prevents users from spending inherited L1 balances on the ER.
    #[cfg(test)]
    fn zero_untouched_writable_accounts_for_batch(
        bank: &Bank,
        txs: &[VersionedTransaction],
        touched: &RwLock<HashSet<Pubkey>>,
        delegated: &HashSet<Pubkey>,
    ) {
        Self::zero_untouched_writable_accounts_for_batch_with_policy(
            bank, txs, touched, delegated, false,
        );
    }

    fn zero_untouched_writable_accounts_for_batch_with_policy(
        bank: &Bank,
        txs: &[VersionedTransaction],
        touched: &RwLock<HashSet<Pubkey>>,
        delegated: &HashSet<Pubkey>,
        enforce_account_access: bool,
    ) {
        if !enforce_account_access && delegated.is_empty() {
            return;
        }

        let touched_read = touched.read().unwrap();
        let mut accounts_to_zero = HashSet::new();

        for tx in txs {
            let message = &tx.message;
            let static_keys = message.static_account_keys();

            for (i, key) in static_keys.iter().enumerate() {
                if !message.is_maybe_writable_with_reserved_addresses(
                    i,
                    Some(bank.get_reserved_account_keys()),
                ) {
                    continue;
                }

                // Skip delegated accounts - they keep their L1 balance
                if delegated.contains(key) {
                    continue;
                }

                // Skip already-touched accounts - their balance is real
                if touched_read.contains(key) {
                    continue;
                }

                // Skip accounts already queued by an earlier tx in this batch
                if accounts_to_zero.contains(key) {
                    continue;
                }

                // Skip infrastructure accounts
                if Self::is_infrastructure_account(key) {
                    continue;
                }

                accounts_to_zero.insert(*key);
            }
        }
        drop(touched_read);

        if accounts_to_zero.is_empty() {
            return;
        }

        let mut zeroed_accounts = Vec::new();
        for key in &accounts_to_zero {
            // Zero the inherited L1 balance
            if let Some(mut account) = bank.get_account(key) {
                if account.lamports() > 0 {
                    account.set_lamports(0);
                    bank.store_account(key, &account);
                    zeroed_accounts.push(*key);
                }
            }
        }

        if !zeroed_accounts.is_empty() {
            touched.write().unwrap().extend(zeroed_accounts);
        }
    }

    fn writable_accounts_for_batch(bank: &Bank, txs: &[VersionedTransaction]) -> HashSet<Pubkey> {
        txs.iter()
            .flat_map(|tx| {
                tx.message
                    .static_account_keys()
                    .iter()
                    .enumerate()
                    .filter_map(|(i, key)| {
                        tx.message
                            .is_maybe_writable_with_reserved_addresses(
                                i,
                                Some(bank.get_reserved_account_keys()),
                            )
                            .then_some(*key)
                    })
                    .chain(
                        Self::load_transaction_addresses(bank, tx)
                            .map(|loaded_addresses| loaded_addresses.writable)
                            .unwrap_or(vec![]),
                    )
            })
            .collect()
    }

    /// Mark all writable accounts in a transaction batch as touched.
    fn mark_writable_as_touched_for_batch(
        bank: &Bank,
        txs: &[VersionedTransaction],
        touched: &RwLock<HashSet<Pubkey>>,
    ) {
        let mut touched_write = touched.write().unwrap();

        for tx in txs {
            let message = &tx.message;
            let static_keys = message.static_account_keys();

            for (i, key) in static_keys.iter().enumerate() {
                if message.is_maybe_writable_with_reserved_addresses(
                    i,
                    Some(bank.get_reserved_account_keys()),
                ) {
                    touched_write.insert(*key);
                }
            }

            if let Some(loaded_addresses) = Self::load_transaction_addresses(bank, tx) {
                touched_write.extend(loaded_addresses.writable);
            }
        }
    }
}

impl NotifyKeyUpdate for EphemeralTransactionClient {
    fn update_key(&self, _key: &Keypair) -> Result<(), Box<dyn Error>> {
        Ok(())
    }
}

impl solana_rpc::rpc::ErTxExecutor for EphemeralTransactionClient {
    fn checkpoint_admission(&self) -> Option<solana_rpc::northstar::ErAdmissionStatus> {
        let _bank_operation_guard = self.bank_operation_lock.lock().unwrap();
        let session = (*self.session_pda.read().unwrap())?;
        let bank_slot = self.bank().slot();
        let ready = self.active.load(Ordering::Relaxed)
            && self.pending_ingress_v2.load(Ordering::Acquire) == 0
            && self.l1_delegation_context.read().unwrap().is_some();
        let store = self.lineage_store_v2()?;
        let store = store.lock().unwrap();
        let remaining_transitions = if ready {
            store.admission_capacity(bank_slot)
        } else {
            0
        };
        Some(solana_rpc::northstar::ErAdmissionStatus {
            session: session.to_string(),
            bank_slot,
            accepted_er_slot: store.accepted_head().map(|head| head.er_slot),
            sealed_er_slot: store.sealed().map(|head| head.er_slot),
            remaining_transitions,
        })
    }

    fn prepare_preflight(
        &self,
        transaction: &VersionedTransaction,
    ) -> std::result::Result<(), solana_rpc::rpc::ErTxError> {
        if self.session_pda.read().unwrap().is_none()
            || self.l1_delegation_context.read().unwrap().is_none()
            || transaction.sanitize().is_err()
        {
            return Ok(());
        }
        if !self.active.load(Ordering::Relaxed) {
            return Err(solana_rpc::rpc::ErTxError::NotActive);
        }
        let _bank_operation_guard = self.bank_operation_lock.lock().unwrap();
        if self.checkpoint_awaits_settlement() {
            return Err(solana_rpc::rpc::ErTxError::Rejected(
                "canonical checkpoint awaits settlement; retry after settlement".to_string(),
            ));
        }
        let bank = self.bank();
        let frozen = self.frozen_accounts.read().unwrap().clone();
        if self.has_processed_signature(transaction)
            || Self::transaction_writes_frozen_account(&bank, transaction, &frozen)
        {
            return Ok(());
        }
        let recovered = self
            .recover_l1_delegations(&bank, transaction)
            .map_err(|error| {
                self.active.store(false, Ordering::Relaxed);
                solana_rpc::rpc::ErTxError::Rejected(format!(
                    "failed to persist recovered L1 delegation: {error}"
                ))
            })?;
        if recovered > 0 {
            // Preflight may read confirmed/finalized banks instead of the working bank.
            self.freeze_and_rotate_bank(&bank);
        }
        Ok(())
    }

    fn execute_wire(
        &self,
        wire_transaction: Vec<u8>,
    ) -> std::result::Result<(), solana_rpc::rpc::ErTxError> {
        if !self.active.load(Ordering::Relaxed) {
            warn!("Ephemeral rollup not active, rejecting RPC transaction");
            return Err(solana_rpc::rpc::ErTxError::NotActive);
        }

        #[cfg(feature = "vrf-candidate-capture")]
        if let Some(sink) = self.candidate_capture.read().unwrap().as_ref() {
            sink.observe_wire(&wire_transaction);
        }
        let tx =
            bincode::deserialize::<VersionedTransaction>(&wire_transaction).map_err(|err| {
                solana_rpc::rpc::ErTxError::Rejected(format!(
                    "failed to deserialize ER transaction: {err}"
                ))
            })?;

        let _bank_operation_guard = self.bank_operation_lock.lock().unwrap();
        if self.checkpoint_awaits_settlement() {
            return Err(solana_rpc::rpc::ErTxError::Rejected(
                "canonical checkpoint awaits settlement; retry after settlement".to_string(),
            ));
        }
        let enforce_account_access = self.session_pda.read().unwrap().is_some();
        if enforce_account_access && self.has_processed_signature(&tx) {
            return Err(solana_rpc::rpc::ErTxError::Rejected(
                "transaction already processed".to_string(),
            ));
        }
        let bank = self.bank();
        let frozen_accounts = self.frozen_accounts.read().unwrap().clone();
        if Self::transaction_writes_frozen_account(&bank, &tx, &frozen_accounts) {
            return Err(solana_rpc::rpc::ErTxError::Rejected(
                "transaction writes to account pending undelegation".to_string(),
            ));
        }
        if enforce_account_access {
            self.recover_l1_delegations(&bank, &tx).map_err(|error| {
                self.active.store(false, Ordering::Relaxed);
                solana_rpc::rpc::ErTxError::Rejected(format!(
                    "failed to persist recovered L1 delegation: {error}"
                ))
            })?;
        }
        if Self::transaction_writes_frozen_account(
            &bank,
            &tx,
            &self.frozen_accounts.read().unwrap(),
        ) {
            return Err(solana_rpc::rpc::ErTxError::Rejected(
                "transaction writes to account pending undelegation".to_string(),
            ));
        }
        let delegated_accounts = self.delegated_accounts.read().unwrap().clone();
        let touched_accounts = self.touched_accounts.read().unwrap().clone();
        if !Self::is_transaction_allowed_on_bank_with_policy(
            &bank,
            &tx,
            &delegated_accounts,
            &touched_accounts,
            enforce_account_access,
        ) {
            let signature = tx
                .signatures
                .first()
                .map(|signature| signature.to_string())
                .unwrap_or_default();
            warn!("Transaction rejected: writes to non-delegated accounts. sig={signature}");
            return Err(solana_rpc::rpc::ErTxError::Rejected(
                "transaction writes to non-delegated accounts".to_string(),
            ));
        }

        let txs = vec![tx];
        let writable_accounts = Self::writable_accounts_for_batch(&bank, &txs);
        let rotate_after_batch = Self::batch_uses_upgradeable_loader(&txs);
        if rotate_after_batch {
            self.evict_loader_writes_from_program_cache(&bank, &writable_accounts);
        }
        Self::zero_untouched_writable_accounts_for_batch_with_policy(
            &bank,
            &txs,
            &self.touched_accounts,
            &delegated_accounts,
            enforce_account_access,
        );
        self.execute_transactions(&bank, txs.clone())
            .map_err(|err| {
                solana_rpc::rpc::ErTxError::Rejected(format!(
                    "ER transaction execution failed: {err}"
                ))
            })?;
        self.capture_overlay_accounts(&bank, &writable_accounts);
        Self::mark_writable_as_touched_for_batch(&bank, &txs, &self.touched_accounts);
        if let Err(err) = self.persist_unsettled_updates(&bank, &writable_accounts, &txs) {
            self.active.store(false, Ordering::Relaxed);
            return Err(solana_rpc::rpc::ErTxError::Rejected(format!(
                "committed ER transaction could not be persisted; ER deactivated: {err}"
            )));
        }
        if rotate_after_batch {
            self.evict_loader_writes_from_program_cache(&bank, &writable_accounts);
            self.freeze_and_rotate_bank(&bank);
        } else {
            self.publish_processed_slot(&bank);
        }

        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use {
        super::*,
        solana_account::AccountSharedData,
        solana_address_lookup_table_interface::{
            self as address_lookup_table,
            state::{AddressLookupTable, LookupTableMeta},
        },
        solana_fee_structure::FeeDetails,
        solana_keypair::{keypair_from_seed, Keypair, Signer},
        solana_leader_schedule::SlotLeader,
        solana_message::{
            v0::{self, MessageAddressTableLookup},
            Message, MessageHeader,
        },
        solana_sdk_ids::system_program,
        solana_svm::transaction_execution_result::TransactionLoadedAccountsStats,
        solana_transaction::{versioned::VersionedTransaction, Transaction},
        solana_transaction_context::transaction::TransactionReturnData,
        std::{borrow::Cow, sync::Arc},
    };

    fn create_test_bank() -> solana_runtime::bank::Bank {
        use solana_genesis_config::GenesisConfig;
        let genesis_config = GenesisConfig::new(&[], &[]);
        solana_runtime::bank::Bank::new_for_tests(&genesis_config)
    }

    fn fund_account(bank: &solana_runtime::bank::Bank, pubkey: &Pubkey, lamports: u64) {
        let account = AccountSharedData::new(lamports, 0, &system_program::id());
        bank.store_account(pubkey, &account);
    }

    #[test]
    fn regression_recovery_preserves_guards_and_durability() {
        for case in [
            "missing_record",
            "foreign_record_owner",
            "wrong_grid",
            "wrong_bump",
            "invalid_layout",
            "pending_undelegation",
            "er_only_record",
            "foreign_account_owner",
            "unrelated_l1_write",
            "frozen_account",
            "invalid_signature",
            "invalid_message",
            "journal_failure",
            "restored_binding",
            "restored_pending_undelegation",
        ] {
            let l1 = create_test_bank();
            let portal = Pubkey::new_unique();
            let payer = Keypair::new();
            let destination = Pubkey::new_unique();
            let account_owner = if case == "foreign_account_owner" {
                system_program::id()
            } else {
                portal
            };
            l1.store_account(
                &payer.pubkey(),
                &AccountSharedData::new(100_000_000, 0, &account_owner),
            );
            let (record_key, bump) =
                northstar_portal::find_delegation_record_pda(&portal, &payer.pubkey());
            let record = northstar_portal::DelegationRecord {
                discriminator: northstar_portal::DelegationRecord::DISCRIMINATOR,
                owner_program: system_program::id(),
                grid_id: if case == "wrong_grid" { 1 } else { 0 },
                bump: if case == "wrong_bump" {
                    bump.wrapping_add(1)
                } else {
                    bump
                },
            };
            let mut data = borsh::to_vec(&record).unwrap();
            if case == "invalid_layout" {
                data[0] ^= 1;
            }
            let record_owner = if case == "foreign_record_owner" {
                system_program::id()
            } else {
                portal
            };
            let mut record_account = AccountSharedData::new(2_000_000, data.len(), &record_owner);
            record_account.set_data_from_slice(&data);
            if !matches!(case, "missing_record" | "er_only_record") {
                l1.store_account(&record_key, &record_account);
            }
            if matches!(
                case,
                "pending_undelegation" | "restored_pending_undelegation"
            ) {
                let request = Pubkey::find_program_address(
                    &[b"undelegation_request", payer.pubkey().as_ref()],
                    &portal,
                )
                .0;
                l1.store_account(&request, &AccountSharedData::new(1_000_000, 1, &portal));
            }
            if case == "unrelated_l1_write" {
                fund_account(&l1, &destination, 1_000_000);
            }
            l1.freeze();
            let l1 = Arc::new(l1);
            let mut bank = Bank::new_from_parent_ephemeral_isolated(
                l1.clone(),
                SlotLeader::default(),
                1u64 << 40,
            );
            bank.configure_er(
                &crate::EphemeralRollupSettings::zero_fee_structure(),
                crate::DEFAULT_ER_TRANSACTION_MAX_AGE,
            );
            if case == "er_only_record" {
                bank.store_account(&record_key, &record_account);
            }
            let forks = BankForks::new_rw_arc_ephemeral(bank);
            let bank = forks.read().unwrap().working_bank();
            let mut client = EphemeralTransactionClient::new(
                forks,
                Arc::new(Mutex::new(())),
                Arc::new(RwLock::new(HashSet::new())),
                Arc::new(RwLock::new(HashSet::new())),
                Arc::new(AtomicBool::new(true)),
            );
            client.portal_program_id = portal;
            *client.session_pda.write().unwrap() = Some(Pubkey::new_unique());
            client.set_l1_delegation_bank(l1, 0);
            if matches!(case, "restored_binding" | "restored_pending_undelegation") {
                let restored = AccountSharedData::new(10_000_000, 0, &system_program::id());
                bank.store_account(&payer.pubkey(), &restored);
                client
                    .er_account_overlay
                    .write()
                    .unwrap()
                    .insert(payer.pubkey(), restored);
                client
                    .touched_accounts
                    .write()
                    .unwrap()
                    .insert(payer.pubkey());
            }
            if case == "frozen_account" {
                client
                    .frozen_accounts
                    .write()
                    .unwrap()
                    .insert(payer.pubkey());
            }
            let transaction = Transaction::new_signed_with_payer(
                &[solana_system_interface::instruction::transfer(
                    &payer.pubkey(),
                    &destination,
                    1_000_000,
                )],
                Some(&payer.pubkey()),
                &[&payer],
                bank.last_blockhash(),
            );
            let mut transaction = VersionedTransaction::from(transaction);
            if case == "invalid_signature" {
                transaction.signatures[0] = solana_signature::Signature::default();
            }
            if case == "invalid_message" {
                if let VersionedMessage::Legacy(message) = &mut transaction.message {
                    message.header.num_readonly_signed_accounts = 2;
                }
            }
            let directory = tempfile::TempDir::new().unwrap();
            if case == "journal_failure" {
                let state_dir = directory.path().join("state");
                client.unsettled_state_store.configure(state_dir.clone());
                client
                    .unsettled_state_store
                    .begin_session(crate::unsettled_state::UnsettledSessionIdentity {
                        format_version: 1,
                        portal_program_id: portal.to_bytes(),
                        session_pda: client.session_pda.read().unwrap().unwrap().to_bytes(),
                        nonce: 3,
                        created_at: 10,
                        authority: Pubkey::new_unique().to_bytes(),
                        validator: Pubkey::new_unique().to_bytes(),
                        grid_id: 0,
                        ttl_slots: 100,
                        fee_cap: 1_000,
                        settlement_interval_slots: 75,
                        bump: 254,
                    })
                    .unwrap();
                client.unsettled_state_store.enable_writes();
                std::fs::remove_dir_all(&state_dir).unwrap();
                std::fs::write(&state_dir, b"regular file barrier").unwrap();
            }
            let before = bank.get_account(&payer.pubkey()).unwrap();
            let touched_before = client.touched_accounts.read().unwrap().clone();
            let recovered = client.recover_l1_delegations(&bank, &transaction);
            if case == "journal_failure" {
                assert!(recovered.is_err());
                assert!(solana_rpc::rpc::ErTxExecutor::execute_wire(
                    &client,
                    bincode::serialize(&transaction).unwrap()
                )
                .is_err());
                assert!(!client.active.load(Ordering::Relaxed));
            } else {
                assert_eq!(
                    recovered.unwrap(),
                    usize::from(case == "restored_binding"),
                    "case={case}"
                );
            }
            if case == "restored_pending_undelegation" {
                assert!(solana_rpc::rpc::ErTxExecutor::execute_wire(
                    &client,
                    bincode::serialize(&transaction).unwrap()
                )
                .is_err());
                assert!(client.active.load(Ordering::Relaxed));
            }
            assert_eq!(
                client
                    .delegated_accounts
                    .read()
                    .unwrap()
                    .contains(&payer.pubkey()),
                case == "restored_binding",
                "case={case}"
            );
            assert_eq!(
                *client.touched_accounts.read().unwrap(),
                touched_before,
                "case={case}"
            );
            assert_eq!(
                bank.get_account(&payer.pubkey()).unwrap(),
                before,
                "case={case}"
            );
        }
    }

    #[test]
    fn test_untouched_account_zeroed_before_execution() {
        let bank = create_test_bank();
        let delegated_pubkey = Pubkey::new_unique();

        // Create a delegated account owned by a different program
        let delegated_account = AccountSharedData::new(1_000_000, 0, &Pubkey::new_unique());
        bank.store_account(&delegated_pubkey, &delegated_account);

        // Create a regular user account with 100 SOL
        let user_pubkey = Pubkey::new_unique();
        fund_account(&bank, &user_pubkey, 100_000_000_000);

        let delegated_set: Arc<RwLock<HashSet<Pubkey>>> =
            Arc::new(RwLock::new(vec![delegated_pubkey].into_iter().collect()));
        let touched = Arc::new(RwLock::new(HashSet::new()));

        // Create a test transaction that transfers from user
        use {
            solana_message::Message, solana_system_interface::instruction::transfer,
            solana_transaction::Transaction,
        };

        let blockhash = bank.last_blockhash();
        let ix = transfer(&user_pubkey, &Pubkey::new_unique(), 1_000_000_000);
        let tx = Transaction::new_unsigned(Message::new_with_blockhash(
            &[ix],
            Some(&user_pubkey),
            &blockhash,
        ));
        let tx = VersionedTransaction::from(tx);

        // Zero untouched accounts
        EphemeralTransactionClient::zero_untouched_writable_accounts_for_batch(
            &bank,
            std::slice::from_ref(&tx),
            &touched,
            &delegated_set.read().unwrap(),
        );

        // Verify user's balance is zeroed (or account is removed/zeroed)
        // When lamports is set to 0, some banks may remove the account
        let user_account_opt = bank.get_account(&user_pubkey);
        if let Some(user_account) = user_account_opt {
            assert_eq!(
                user_account.lamports(),
                0,
                "Untouched account should be zeroed"
            );
        }
        // If account is None, it was removed (also acceptable - 0 lamports means deleted)
    }

    #[test]
    fn test_touched_account_keeps_balance() {
        let bank = create_test_bank();
        let delegated_pubkey = Pubkey::new_unique();

        // Create a delegated account
        let delegated_account = AccountSharedData::new(1_000_000, 0, &Pubkey::new_unique());
        bank.store_account(&delegated_pubkey, &delegated_account);

        // Create a regular user account with 100 SOL
        let user_pubkey = Pubkey::new_unique();
        fund_account(&bank, &user_pubkey, 100_000_000_000);

        let delegated_set: Arc<RwLock<HashSet<Pubkey>>> =
            Arc::new(RwLock::new(vec![delegated_pubkey].into_iter().collect()));
        let touched = Arc::new(RwLock::new(HashSet::new()));

        // Mark the user account as touched
        touched.write().unwrap().insert(user_pubkey);

        // Create a test transaction
        use {
            solana_message::Message, solana_system_interface::instruction::transfer,
            solana_transaction::Transaction,
        };

        let blockhash = bank.last_blockhash();
        let ix = transfer(&user_pubkey, &Pubkey::new_unique(), 1_000_000_000);
        let tx = Transaction::new_unsigned(Message::new_with_blockhash(
            &[ix],
            Some(&user_pubkey),
            &blockhash,
        ));
        let tx = VersionedTransaction::from(tx);

        // Zero untouched accounts
        EphemeralTransactionClient::zero_untouched_writable_accounts_for_batch(
            &bank,
            std::slice::from_ref(&tx),
            &touched,
            &delegated_set.read().unwrap(),
        );

        // Verify user's balance is preserved
        let user_account = bank.get_account(&user_pubkey).unwrap();
        assert_eq!(
            user_account.lamports(),
            100_000_000_000,
            "Touched account should keep balance"
        );
    }

    #[test]
    fn test_delegated_account_not_zeroed() {
        let bank = create_test_bank();
        let delegated_pubkey = Pubkey::new_unique();

        // Create a delegated account with 50 SOL
        let delegated_account = AccountSharedData::new(50_000_000_000, 0, &Pubkey::new_unique());
        bank.store_account(&delegated_pubkey, &delegated_account);

        let delegated_set: Arc<RwLock<HashSet<Pubkey>>> =
            Arc::new(RwLock::new(vec![delegated_pubkey].into_iter().collect()));
        let touched = Arc::new(RwLock::new(HashSet::new()));

        // Create a test transaction that uses the delegated account as writable
        use {solana_message::Message, solana_transaction::Transaction};

        let blockhash = bank.last_blockhash();
        // Create a simple transaction with the delegated account as the fee payer (writable)
        let tx = Transaction::new_unsigned(Message::new_with_blockhash(
            &[],
            Some(&delegated_pubkey),
            &blockhash,
        ));
        let tx = VersionedTransaction::from(tx);

        // Zero untouched accounts
        EphemeralTransactionClient::zero_untouched_writable_accounts_for_batch(
            &bank,
            std::slice::from_ref(&tx),
            &touched,
            &delegated_set.read().unwrap(),
        );

        // Verify delegated account keeps its balance
        let delegated_account = bank.get_account(&delegated_pubkey).unwrap();
        assert_eq!(
            delegated_account.lamports(),
            50_000_000_000,
            "Delegated account should keep balance"
        );
    }

    #[test]
    fn test_unrestricted_mode_skips_zeroing() {
        let bank = create_test_bank();

        // Create a regular user account with 100 SOL
        let user_pubkey = Pubkey::new_unique();
        fund_account(&bank, &user_pubkey, 100_000_000_000);

        // Empty delegated set = unrestricted mode
        let delegated_set: Arc<RwLock<HashSet<Pubkey>>> = Arc::new(RwLock::new(HashSet::new()));
        let touched = Arc::new(RwLock::new(HashSet::new()));

        // Create a test transaction
        use {
            solana_message::Message, solana_system_interface::instruction::transfer,
            solana_transaction::Transaction,
        };

        let blockhash = bank.last_blockhash();
        let ix = transfer(&user_pubkey, &Pubkey::new_unique(), 1_000_000_000);
        let tx = Transaction::new_unsigned(Message::new_with_blockhash(
            &[ix],
            Some(&user_pubkey),
            &blockhash,
        ));
        let tx = VersionedTransaction::from(tx);

        // Zero untouched accounts
        EphemeralTransactionClient::zero_untouched_writable_accounts_for_batch(
            &bank,
            std::slice::from_ref(&tx),
            &touched,
            &delegated_set.read().unwrap(),
        );

        // Verify user's balance is preserved (no zeroing in unrestricted mode)
        let user_account = bank.get_account(&user_pubkey).unwrap();
        assert_eq!(
            user_account.lamports(),
            100_000_000_000,
            "Account should keep balance in unrestricted mode"
        );
    }

    #[test]
    fn test_zeroing_marks_zeroed_account_touched() {
        let bank = create_test_bank();
        let delegated_pubkey = Pubkey::new_unique();
        bank.store_account(
            &delegated_pubkey,
            &AccountSharedData::new(1_000_000, 0, &Pubkey::new_unique()),
        );

        let user_pubkey = Pubkey::new_unique();
        fund_account(&bank, &user_pubkey, 100_000_000_000);

        let delegated_set: Arc<RwLock<HashSet<Pubkey>>> =
            Arc::new(RwLock::new(vec![delegated_pubkey].into_iter().collect()));
        let touched = Arc::new(RwLock::new(HashSet::new()));

        let blockhash = bank.last_blockhash();
        let ix = solana_system_interface::instruction::transfer(
            &user_pubkey,
            &Pubkey::new_unique(),
            1_000_000,
        );
        let tx = Transaction::new_unsigned(Message::new_with_blockhash(
            &[ix],
            Some(&user_pubkey),
            &blockhash,
        ));
        let tx = VersionedTransaction::from(tx);

        EphemeralTransactionClient::zero_untouched_writable_accounts_for_batch(
            &bank,
            std::slice::from_ref(&tx),
            &touched,
            &delegated_set.read().unwrap(),
        );

        assert!(
            touched.read().unwrap().contains(&user_pubkey),
            "Zeroed account should be marked touched"
        );
    }

    fn create_test_bank_forks_with_accounts(
        accounts: &[(Pubkey, u64)],
    ) -> (Arc<Bank>, Arc<RwLock<BankForks>>) {
        use solana_genesis_config::GenesisConfig;
        let genesis_config = GenesisConfig::new(&[], &[]);
        let bank = Bank::new_for_tests(&genesis_config);

        for (pubkey, lamports) in accounts {
            let account = AccountSharedData::new(*lamports, 0, &system_program::id());
            bank.store_account(pubkey, &account);
        }

        bank.freeze();
        let bank_forks = BankForks::new_rw_arc(bank);
        let bank = bank_forks.read().unwrap().root_bank();
        (bank, bank_forks)
    }

    fn create_client_with_delegated(
        bank_forks: Arc<RwLock<BankForks>>,
        delegated: Vec<Pubkey>,
    ) -> EphemeralTransactionClient {
        let delegated_set = Arc::new(RwLock::new(delegated.into_iter().collect()));
        let touched_set = Arc::new(RwLock::new(HashSet::new()));
        EphemeralTransactionClient::new(
            bank_forks,
            Arc::new(Mutex::new(())),
            delegated_set,
            touched_set,
            Arc::new(AtomicBool::new(true)),
        )
    }

    fn create_client_with_history(
        bank_forks: Arc<RwLock<BankForks>>,
        delegated: Vec<Pubkey>,
        er_history_store: Arc<ErHistoryStore>,
    ) -> EphemeralTransactionClient {
        let delegated_set = Arc::new(RwLock::new(delegated.into_iter().collect()));
        let touched_set = Arc::new(RwLock::new(HashSet::new()));
        EphemeralTransactionClient::new_with_history(
            bank_forks,
            Arc::new(Mutex::new(())),
            delegated_set,
            touched_set,
            Arc::new(AtomicBool::new(true)),
            er_history_store,
        )
    }

    /// Helper to create a simple transfer transaction
    fn create_transfer_tx(
        fee_payer: &Keypair,
        from: Pubkey,
        to: Pubkey,
        blockhash: solana_hash::Hash,
    ) -> VersionedTransaction {
        use {solana_message::VersionedMessage, solana_system_interface::instruction::transfer};
        let instruction = transfer(&from, &to, 1_000_000);
        let message = VersionedMessage::Legacy(Message::new_with_blockhash(
            &[instruction],
            Some(&fee_payer.pubkey()),
            &blockhash,
        ));
        VersionedTransaction::try_new(message, &[fee_payer]).unwrap()
    }

    fn create_transfer_tx_with_amount(
        fee_payer: &Keypair,
        from: Pubkey,
        to: Pubkey,
        lamports: u64,
        blockhash: solana_hash::Hash,
    ) -> VersionedTransaction {
        use {solana_message::VersionedMessage, solana_system_interface::instruction::transfer};
        let instruction = transfer(&from, &to, lamports);
        let message = VersionedMessage::Legacy(Message::new_with_blockhash(
            &[instruction],
            Some(&fee_payer.pubkey()),
            &blockhash,
        ));
        VersionedTransaction::try_new(message, &[fee_payer]).unwrap()
    }

    fn execute_canonical_checkpoint_fixture() -> CheckpointArtifactV1 {
        execute_checkpoint_for_session(Pubkey::new_from_array([9; 32]))
    }

    pub(super) fn execute_checkpoint_for_session(session: Pubkey) -> CheckpointArtifactV1 {
        let source = keypair_from_seed(&[7; 32]).unwrap();
        let recipient = Pubkey::new_from_array([8; 32]);
        // Genesis time enters the blockhash and therefore the signed transaction bytes.
        let genesis = solana_genesis_config::GenesisConfig {
            creation_time: 1_700_000_000,
            ..solana_genesis_config::GenesisConfig::new(&[], &[])
        };
        let bank = solana_runtime::bank::Bank::new_from_parent(
            Arc::new(solana_runtime::bank::Bank::new_for_tests(&genesis)),
            SlotLeader::default(),
            1,
        );
        fund_account(&bank, &source.pubkey(), 100_000_000);
        fund_account(&bank, &recipient, 1_000_000);
        let blockhash = bank.last_blockhash();
        let bank_forks = BankForks::new_rw_arc(bank);
        let client = create_client_with_history(
            bank_forks,
            vec![source.pubkey(), recipient],
            Arc::new(ErHistoryStore::default()),
        );
        *client.session_pda.write().unwrap() = Some(session);

        for index in 0..CANONICAL_CHECKPOINT_STEPS_V1 {
            let transaction = create_transfer_tx_with_amount(
                &source,
                source.pubkey(),
                recipient,
                index as u64 + 1_000,
                blockhash,
            );
            <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
                &client,
                vec![bincode::serialize(&transaction).unwrap()],
                &SendTransactionServiceStats::default(),
            );
        }

        client.checkpoint_artifact_v1().unwrap()
    }

    #[test]
    fn test_empty_session_cannot_spend_untouched_l1_balance() {
        let source = Keypair::new();
        let recipient = Pubkey::new_unique();
        let bank = create_test_bank();
        fund_account(&bank, &source.pubkey(), 10_000_000);
        let blockhash = bank.last_blockhash();
        let bank_forks = BankForks::new_rw_arc(bank);
        let bank = bank_forks.read().unwrap().root_bank();
        let client =
            create_client_with_history(bank_forks, vec![], Arc::new(ErHistoryStore::default()));
        *client.session_pda.write().unwrap() = Some(Pubkey::new_unique());
        let tx = create_transfer_tx(&source, source.pubkey(), recipient, blockhash);

        let result =
            solana_rpc::rpc::ErTxExecutor::execute_wire(&client, bincode::serialize(&tx).unwrap());

        assert!(matches!(
            result,
            Err(solana_rpc::rpc::ErTxError::Rejected(_))
        ));
        assert_eq!(bank.get_balance(&recipient), 0);
    }

    #[test]
    fn test_replayed_er_transaction_is_not_executed_twice() {
        let source = Keypair::new();
        let recipient = Pubkey::new_unique();
        let bank = create_test_bank();
        fund_account(&bank, &source.pubkey(), 10_000_000);
        let blockhash = bank.last_blockhash();
        let bank_forks = BankForks::new_rw_arc(bank);
        let bank = bank_forks.read().unwrap().root_bank();
        let client = create_client_with_history(
            bank_forks,
            vec![source.pubkey()],
            Arc::new(ErHistoryStore::default()),
        );
        *client.session_pda.write().unwrap() = Some(Pubkey::new_unique());
        let tx = create_transfer_tx(&source, source.pubkey(), recipient, blockhash);
        let wire = bincode::serialize(&tx).unwrap();

        <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
            &client,
            vec![wire.clone()],
            &SendTransactionServiceStats::default(),
        );
        <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
            &client,
            vec![wire],
            &SendTransactionServiceStats::default(),
        );

        assert_eq!(bank.get_balance(&recipient), 1_000_000);
    }

    #[test]
    fn test_send_transactions_in_batch_executes_multiple_transfers_and_records_history() {
        let fee_payer_a = Keypair::new();
        let fee_payer_b = Keypair::new();
        let recipient_a = Pubkey::new_unique();
        let recipient_b = Pubkey::new_unique();
        let bank = create_test_bank();
        fund_account(&bank, &fee_payer_a.pubkey(), 10_000_000);
        fund_account(&bank, &fee_payer_b.pubkey(), 10_000_000);
        let blockhash = bank.last_blockhash();
        let bank_forks = BankForks::new_rw_arc(bank);
        let bank = bank_forks.read().unwrap().root_bank();
        let er_history_store = Arc::new(ErHistoryStore::default());
        let client = create_client_with_history(
            bank_forks,
            vec![fee_payer_a.pubkey(), fee_payer_b.pubkey()],
            er_history_store.clone(),
        );
        *client.session_pda.write().unwrap() = Some(Pubkey::new_unique());

        let tx_a = create_transfer_tx(&fee_payer_a, fee_payer_a.pubkey(), recipient_a, blockhash);
        let signature_a = tx_a.signatures[0];
        let tx_b = create_transfer_tx(&fee_payer_b, fee_payer_b.pubkey(), recipient_b, blockhash);
        let signature_b = tx_b.signatures[0];

        <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
            &client,
            vec![
                bincode::serialize(&tx_a).unwrap(),
                bincode::serialize(&tx_b).unwrap(),
            ],
            &SendTransactionServiceStats::default(),
        );

        assert_eq!(bank.get_balance(&recipient_a), 1_000_000);
        assert_eq!(bank.get_balance(&recipient_b), 1_000_000);

        er_history_store.finalize_slot(&bank);
        assert!(
            er_history_store
                .get_transaction(
                    &signature_a,
                    solana_rpc_client_types::config::CommitmentConfig::confirmed(),
                )
                .is_some(),
            "first transaction should be recorded in ER history"
        );
        assert!(
            er_history_store
                .get_transaction(
                    &signature_b,
                    solana_rpc_client_types::config::CommitmentConfig::confirmed(),
                )
                .is_some(),
            "second transaction should be recorded in ER history"
        );
        for (signature, recipient) in [(signature_a, recipient_a), (signature_b, recipient_b)] {
            let replay = er_history_store
                .get_replay_capture(
                    &signature,
                    solana_rpc_client_types::config::CommitmentConfig::finalized(),
                )
                .expect("checkpoint transaction should retain replay account values");
            assert_eq!(
                replay
                    .accounts
                    .iter()
                    .map(|account| account.transaction_index)
                    .collect::<Vec<_>>(),
                (0..replay.accounts.len() as u32).collect::<Vec<_>>()
            );
            let recipient = replay
                .accounts
                .iter()
                .find(|account| account.key == recipient)
                .expect("recipient account should be captured");
            assert_eq!(recipient.pre_account.lamports(), 0);
            assert_eq!(recipient.post_account.lamports(), 1_000_000);
            assert!(recipient.touched);
            assert_eq!(replay.prioritization_fee, 0);
        }
    }

    #[test]
    fn partial_checkpoint_sealing_preserves_admission_backpressure() {
        let bank = create_test_bank();
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        fund_account(&bank, &payer.pubkey(), 10_000_000);
        let blockhash = bank.last_blockhash();
        let history = Arc::new(ErHistoryStore::default());
        let client =
            create_client_with_history(BankForks::new_rw_arc(bank), vec![payer.pubkey()], history);
        *client.session_pda.write().unwrap() = Some(Pubkey::new_unique());
        assert!(!client.seal_checkpoint_if_nonempty());
        let send = |amount| {
            let transaction = VersionedTransaction::from(Transaction::new_signed_with_payer(
                &[solana_system_interface::instruction::transfer(
                    &payer.pubkey(),
                    &recipient,
                    amount,
                )],
                Some(&payer.pubkey()),
                &[&payer],
                blockhash,
            ));
            <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
                &client,
                vec![bincode::serialize(&transaction).unwrap()],
                &SendTransactionServiceStats::default(),
            );
        };
        send(1_000_000);
        assert!(client.checkpoint_artifact_v1().is_none());
        assert!(client.seal_checkpoint_if_nonempty());
        let artifact = client.checkpoint_artifact_v1().unwrap();
        assert_eq!(artifact.checkpoint.step_count, 1);
        artifact.verify().unwrap();
        send(2_000_000);
        assert_eq!(client.bank().get_balance(&recipient), 1_000_000);
        assert!(client.seal_checkpoint_if_nonempty());
        assert_eq!(client.checkpoint_artifact_v1().unwrap(), artifact);
        assert!(client.consume_checkpoint_artifact_v1(artifact.checkpoint.er_slot));
        assert!(!client.seal_checkpoint_if_nonempty());
        send(2_000_000);
        assert_eq!(client.bank().get_balance(&recipient), 3_000_000);
        assert!(client.seal_checkpoint_if_nonempty());
        assert_eq!(
            client
                .checkpoint_artifact_v1()
                .unwrap()
                .checkpoint
                .step_count,
            1
        );
    }

    #[test]
    fn rpc_checkpoint_backpressure_preserves_state_across_settlement() {
        use solana_rpc::rpc::{ErTxError, ErTxExecutor};

        for step_count in [1, CANONICAL_CHECKPOINT_STEPS_V1] {
            let payer = Keypair::new();
            let bank = create_test_bank();
            fund_account(&bank, &payer.pubkey(), 100_000_000);
            let blockhash = bank.last_blockhash();
            let history = Arc::new(ErHistoryStore::default());
            let client = create_client_with_history(
                BankForks::new_rw_arc(bank),
                vec![payer.pubkey()],
                Arc::clone(&history),
            );
            *client.session_pda.write().unwrap() = Some(Pubkey::new_unique());
            let next_transaction = || {
                let recipient = Pubkey::new_unique();
                let transaction = create_transfer_tx(&payer, payer.pubkey(), recipient, blockhash);
                (
                    recipient,
                    transaction.signatures[0],
                    bincode::serialize(&transaction).unwrap(),
                )
            };
            let (mut recipient, mut signature, mut wire) = next_transaction();
            let mut previous_state_root = None;

            for _ in 0..3 {
                for _ in 0..step_count {
                    client.execute_wire(wire).unwrap();
                    assert_eq!(client.bank().get_balance(&recipient), 1_000_000);
                    assert!(history
                        .get_signature_status(&signature)
                        .unwrap()
                        .status
                        .is_ok());
                    (recipient, signature, wire) = next_transaction();
                }
                assert!(client.seal_checkpoint_if_nonempty());
                let artifact = client.checkpoint_artifact_v1().unwrap();
                artifact.verify().unwrap();
                assert_eq!(artifact.checkpoint.step_count as usize, step_count);
                if let Some(root) = previous_state_root {
                    assert_eq!(artifact.checkpoint.previous_state_root, root);
                }
                previous_state_root = Some(artifact.checkpoint.new_state_root);
                let payer_balance = client.bank().get_balance(&payer.pubkey());

                for _ in 0..3 {
                    assert!(matches!(
                        client.execute_wire(wire.clone()),
                        Err(ErTxError::Rejected(message))
                            if message == "canonical checkpoint awaits settlement; retry after settlement"
                    ));
                    assert_eq!(client.bank().get_balance(&payer.pubkey()), payer_balance);
                    assert_eq!(client.bank().get_balance(&recipient), 0);
                    assert!(history.get_signature_status(&signature).is_none());
                    assert!(!client
                        .er_account_overlay
                        .read()
                        .unwrap()
                        .contains_key(&recipient));
                    assert!(!client.touched_accounts.read().unwrap().contains(&recipient));
                    assert_eq!(client.checkpoint_artifact_v1().unwrap(), artifact);
                    assert!(client.active.load(Ordering::Relaxed));
                }
                assert!(!client.consume_checkpoint_artifact_v1(artifact.checkpoint.er_slot + 1));
                assert!(client.consume_checkpoint_artifact_v1(artifact.checkpoint.er_slot));
            }

            client.execute_wire(wire).unwrap();
            assert_eq!(client.bank().get_balance(&recipient), 1_000_000);
            assert!(client.seal_checkpoint_if_nonempty());
            let artifact = client.checkpoint_artifact_v1().unwrap();
            artifact.verify().unwrap();
            assert_eq!(
                Some(artifact.checkpoint.previous_state_root),
                previous_state_root
            );
            assert!(client.active.load(Ordering::Relaxed));
        }
    }

    #[test]
    fn supported_sbf_checkpoint_retains_replay_account_values() {
        supported_sbf_checkpoint_with_fee(5_000, Pubkey::new_from_array([9; 32]));
    }

    #[test]
    fn gasless_sbf_checkpoint_retains_replay_account_values() {
        supported_sbf_checkpoint_with_fee(0, Pubkey::new_from_array([9; 32]));
    }

    #[test]
    fn partial_sbf_checkpoints_reproduce_history_public_inputs() {
        for count in [1, 2, 3, 15] {
            supported_sbf_checkpoint_with_steps(0, Pubkey::new_unique(), count);
        }
    }

    pub(super) fn supported_sbf_checkpoint_with_fee(
        lamports_per_signature: u64,
        session: Pubkey,
    ) -> (CheckpointArtifactV1, Arc<ErHistoryStore>) {
        supported_sbf_checkpoint_with_steps(lamports_per_signature, session, 16)
    }

    pub(crate) fn supported_sbf_checkpoint_with_steps(
        lamports_per_signature: u64,
        session: Pubkey,
        step_count: usize,
    ) -> (CheckpointArtifactV1, Arc<ErHistoryStore>) {
        supported_sbf_checkpoint_with_target_offset(lamports_per_signature, session, step_count, 64)
    }

    pub(super) fn supported_sbf_checkpoint_with_target_offset(
        lamports_per_signature: u64,
        session: Pubkey,
        step_count: usize,
        target_offset: u8,
    ) -> (CheckpointArtifactV1, Arc<ErHistoryStore>) {
        supported_sbf_checkpoint_with_owner(
            lamports_per_signature,
            session,
            step_count,
            target_offset,
            None,
        )
    }

    pub(super) fn supported_sbf_checkpoint_with_owner(
        lamports_per_signature: u64,
        session: Pubkey,
        step_count: usize,
        target_offset: u8,
        owner_path: Option<&str>,
    ) -> (CheckpointArtifactV1, Arc<ErHistoryStore>) {
        use {
            agave_feature_set::disable_sbpf_v0_execution,
            northstar_replay_harness::proof_fixture::full_transaction_fixture_v1,
            solana_fee_structure::FeeStructure,
            solana_instruction::{AccountMeta, Instruction},
        };

        let fixture = owner_path.map_or_else(
            full_transaction_fixture_v1,
            northstar_replay_harness::proof_fixture::full_transaction_delegation_fixture_v1,
        );
        let signer = keypair_from_seed(&[42; 32]).unwrap();
        let mut bank = create_test_bank();
        bank.deactivate_feature(&disable_sbpf_v0_execution::id());
        bank.configure_er(
            &FeeStructure {
                lamports_per_signature,
                lamports_per_write_lock: 0,
                compute_fee_bins: vec![],
            },
            crate::DEFAULT_ER_TRANSACTION_MAX_AGE,
        );
        for key in [fixture.program_id, fixture.programdata_id] {
            let account = fixture
                .accounts
                .iter()
                .find(|(candidate, _)| candidate == &key)
                .unwrap();
            bank.store_account(&key, &account.1);
        }
        fund_account(&bank, &signer.pubkey(), 10_000_000);
        let targets = (0..step_count)
            .map(|index| {
                let seed = [index as u8 + target_offset; 32];
                if owner_path.is_some() {
                    keypair_from_seed(&seed).unwrap().pubkey()
                } else {
                    Pubkey::new_from_array(seed)
                }
            })
            .collect::<Vec<_>>();
        for target in &targets {
            let account = AccountSharedData::new(1_000_000, 8, &fixture.program_id);
            bank.store_account(target, &account);
        }
        let bank = Bank::new_from_parent(Arc::new(bank), SlotLeader::default(), 1);
        let blockhash = bank.last_blockhash();
        let bank_forks = BankForks::new_rw_arc(bank);
        let bank = bank_forks.read().unwrap().root_bank();
        let history = Arc::new(ErHistoryStore::default());
        let mut delegated = vec![signer.pubkey()];
        delegated.extend(targets.iter().copied());
        let client =
            create_client_with_history(bank_forks, delegated.clone(), Arc::clone(&history));
        client.er_account_overlay.write().unwrap().extend(
            delegated
                .iter()
                .map(|key| (*key, bank.get_account(key).unwrap())),
        );
        *client.session_pda.write().unwrap() = Some(session);

        let mut signatures = Vec::new();
        for target in &targets {
            let transaction = VersionedTransaction::from(Transaction::new_signed_with_payer(
                &[Instruction::new_with_bytes(
                    fixture.program_id,
                    &[1],
                    vec![AccountMeta::new(*target, false)],
                )],
                Some(&signer.pubkey()),
                &[&signer],
                blockhash,
            ));
            signatures.push(transaction.signatures[0]);
            <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
                &client,
                vec![bincode::serialize(&transaction).unwrap()],
                &SendTransactionServiceStats::default(),
            );
        }

        for signature in &signatures {
            let status = history.get_signature_status(signature).unwrap();
            assert!(
                status.status.is_ok(),
                "supported transaction failed: {status:?}"
            );
        }
        assert!(client.seal_checkpoint_if_nonempty());
        let artifact = client
            .checkpoint_artifact_v1()
            .expect("supported transactions should seal a checkpoint");
        assert_eq!(artifact.checkpoint.step_count as usize, step_count);
        artifact.verify().unwrap();
        history.finalize_slot(&bank);
        for ((signature, target), page) in signatures.iter().zip(&targets).zip(&artifact.da.pages) {
            let replay = history
                .get_replay_capture(
                    signature,
                    solana_rpc_client_types::config::CommitmentConfig::finalized(),
                )
                .unwrap();
            let target = replay
                .accounts
                .iter()
                .find(|account| account.key == *target)
                .unwrap();
            assert_eq!(target.pre_account.data()[0], 0);
            assert_eq!(target.post_account.data()[0], 100);
            assert!(target.touched);
            assert_eq!(replay.transaction_fee, lamports_per_signature);
            let transaction: VersionedTransaction =
                bincode::deserialize(&page.transaction).unwrap();
            assert_eq!(transaction.signatures[0], *signature);
            let snapshot: solana_runtime::bank::er_replay::ErReplaySnapshot = bincode::deserialize(
                replay
                    .reexecution_snapshot
                    .as_ref()
                    .expect("snapshot retained"),
            )
            .unwrap();
            let execution = northstar_replay_harness::replay::reexecute(&snapshot, transaction);
            let northstar_replay_harness::txn::BankTxnProcessingResult::Processed {
                result:
                    Ok(solana_svm::transaction_processing_result::ProcessedTransaction::Executed(
                        executed,
                    )),
                ..
            } = execution
            else {
                panic!("snapshot must execute");
            };
            assert!(executed.execution_details.status.is_ok());
            for captured in &replay.accounts {
                let (_, account) = executed
                    .loaded_transaction
                    .accounts
                    .iter()
                    .find(|(key, _)| *key == captured.key)
                    .unwrap();
                assert_eq!(account, &captured.post_account);
            }
            assert!(!executed.execution_details.vm_traces.is_empty());
        }
        use {
            northstar_transaction_proof::{fixture::build_replay_witness_v1, public_inputs_bytes},
            northstar_zk_types::{ErStepPublicInputsV1, FrBytes},
        };
        let mut reference = build_replay_witness_v1().unwrap();
        reference.session_context = northstar_transaction_proof::session_context_bytes_v1(
            [1; 32],
            artifact.checkpoint.session.to_bytes(),
            1,
            0,
            signer.pubkey().to_bytes(),
        );
        let session_public = northstar_transaction_proof::replay(&reference).unwrap();
        let selected_step = (step_count - 1).min(7);
        let page = &artifact.da.pages[selected_step];
        let expected = public_inputs_bytes(ErStepPublicInputsV1 {
            domain: session_public.domain,
            session_context: session_public.session_context,
            slot_step: FrBytes::from_u64_pair(artifact.checkpoint.er_slot, selected_step as u64),
            pre_state_root: FrBytes::new(page.pre_state_root).unwrap(),
            post_state_root: FrBytes::new(page.post_state_root).unwrap(),
            tx_effect_root: FrBytes::new(page.transaction_effect_commitment).unwrap(),
            readonly_l1_root: FrBytes::new(artifact.checkpoint.readonly_l1_root).unwrap(),
            settlement_effect_root: FrBytes::new(artifact.checkpoint.effect_commitment).unwrap(),
        });
        let context = || crate::replay::ReplayContextV1 {
            session_context: reference.session_context.clone(),
            agave_revision: reference.runtime.agave_revision,
            northstar_revision: reference.runtime.northstar_revision,
            vm_config_hash: reference.runtime.vm_config_hash,
            syscall_registry_hash: reference.runtime.syscall_registry_hash,
        };
        let witness = crate::replay::extract_replay_witness_v1(
            &history,
            &artifact,
            selected_step,
            context(),
            &expected,
        )
        .unwrap();
        assert_eq!(
            public_inputs_bytes(northstar_transaction_proof::replay(&witness).unwrap()),
            expected
        );
        for field in 0..8 {
            let mut changed = expected;
            changed[field * 32 + 31] ^= 1;
            assert!(crate::replay::extract_replay_witness_v1(
                &history,
                &artifact,
                selected_step,
                context(),
                &changed
            )
            .is_err());
        }
        let signature = signatures[selected_step];
        let commitment = solana_rpc_client_types::config::CommitmentConfig::finalized();
        let transaction = history.get_transaction(&signature, commitment).unwrap();
        let solana_transaction_status::TransactionWithStatusMeta::Complete(transaction) =
            transaction.tx_with_meta
        else {
            panic!("complete transaction required");
        };
        for case in 0..6 {
            let changed_history = ErHistoryStore::default();
            changed_history
                .record_transaction(&bank, transaction.clone())
                .unwrap();
            let mut capture = history.get_replay_capture(&signature, commitment).unwrap();
            match case {
                0 => capture.reexecution_snapshot = None,
                1 => capture.reexecution_snapshot = Some(vec![0]),
                2 => capture.accounts[1].post_account.data_as_mut_slice()[0] ^= 1,
                3 => capture.accounts[1].pre_account.data_as_mut_slice()[0] ^= 1,
                4 => capture.loaded_accounts_data_size += 1,
                _ => capture.transaction_fee += 1,
            }
            assert!(changed_history.record_replay_capture(signature, capture));
            changed_history.finalize_slot(&bank);
            assert!(
                crate::replay::extract_replay_witness_v1(
                    &changed_history,
                    &artifact,
                    selected_step,
                    context(),
                    &expected
                )
                .is_err(),
                "case {case}"
            );
        }
        (artifact, history)
    }

    #[test]
    fn canonical_checkpoint_uses_sixteen_executed_er_transactions() {
        let artifact = execute_canonical_checkpoint_fixture();
        let first = artifact.canonical_bytes().unwrap();
        for _ in 0..2 {
            let repeated = execute_canonical_checkpoint_fixture();
            assert_eq!(artifact.checkpoint, repeated.checkpoint);
            assert_eq!(first, repeated.canonical_bytes().unwrap());
        }
        assert_eq!(
            CheckpointArtifactV1::decode_verified(&first).unwrap(),
            artifact,
        );
        let source = keypair_from_seed(&[7; 32]).unwrap().pubkey();
        let recipient = Pubkey::new_from_array([8; 32]);
        let mut initial_state = vec![
            StateAccountValueV1 {
                account: source,
                owner: solana_system_interface::program::ID,
                lamports: 100_000_000,
                executable: false,
                rent_epoch: 0,
                data_hash: hashv(&[&[]]).to_bytes(),
            },
            StateAccountValueV1 {
                account: recipient,
                owner: solana_system_interface::program::ID,
                lamports: 1_000_000,
                executable: false,
                rent_epoch: 0,
                data_hash: hashv(&[&[]]).to_bytes(),
            },
        ];
        initial_state.sort_unstable();
        assert_eq!(
            artifact.da.pages[0].pre_state_root,
            state_root_v1(&initial_state).unwrap(),
        );
        assert_eq!(artifact.da.pages.len(), CANONICAL_CHECKPOINT_STEPS_V1);
        assert!(artifact
            .da
            .pages
            .iter()
            .all(|page| !page.transaction.is_empty() && !page.transaction_effect.is_empty()));
    }

    #[test]
    fn completed_checkpoint_blocks_execution_until_consumed() {
        let source = keypair_from_seed(&[17; 32]).unwrap();
        let recipient = Pubkey::new_from_array([18; 32]);
        let bank = create_test_bank();
        fund_account(&bank, &source.pubkey(), 100_000_000);
        fund_account(&bank, &recipient, 1_000_000);
        let blockhash = bank.last_blockhash();
        let bank_forks = BankForks::new_rw_arc(bank);
        let bank = bank_forks.read().unwrap().root_bank();
        let client = create_client_with_history(
            bank_forks,
            vec![source.pubkey(), recipient],
            Arc::new(ErHistoryStore::default()),
        );
        *client.session_pda.write().unwrap() = Some(Pubkey::new_unique());

        for index in 0..CANONICAL_CHECKPOINT_STEPS_V1 {
            let transaction = create_transfer_tx_with_amount(
                &source,
                source.pubkey(),
                recipient,
                index as u64 + 1,
                blockhash,
            );
            <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
                &client,
                vec![bincode::serialize(&transaction).unwrap()],
                &SendTransactionServiceStats::default(),
            );
        }
        assert_eq!(client.checkpoint_capture.read().unwrap().steps.len(), 16);
        let artifact = client.checkpoint_artifact_v1().unwrap();
        let balance_after_checkpoint = bank.get_balance(&recipient);
        let next_transaction =
            create_transfer_tx_with_amount(&source, source.pubkey(), recipient, 100, blockhash);
        let next_wire = bincode::serialize(&next_transaction).unwrap();
        assert!(matches!(
            solana_rpc::rpc::ErTxExecutor::execute_wire(&client, next_wire.clone()),
            Err(solana_rpc::rpc::ErTxError::Rejected(_))
        ));
        assert_eq!(bank.get_balance(&recipient), balance_after_checkpoint);
        <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
            &client,
            vec![next_wire.clone()],
            &SendTransactionServiceStats::default(),
        );
        assert_eq!(bank.get_balance(&recipient), balance_after_checkpoint);
        let sealed = client
            .checkpoint_capture
            .write()
            .unwrap()
            .completed
            .take()
            .unwrap();
        <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
            &client,
            vec![next_wire.clone()],
            &SendTransactionServiceStats::default(),
        );
        assert_eq!(bank.get_balance(&recipient), balance_after_checkpoint);
        assert!(matches!(
            solana_rpc::rpc::ErTxExecutor::execute_wire(&client, next_wire.clone()),
            Err(solana_rpc::rpc::ErTxError::Rejected(_))
        ));
        assert_eq!(bank.get_balance(&recipient), balance_after_checkpoint);
        client.checkpoint_capture.write().unwrap().completed = Some(sealed);

        assert!(client.consume_checkpoint_artifact_v1(artifact.checkpoint.er_slot));
        <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
            &client,
            vec![next_wire],
            &SendTransactionServiceStats::default(),
        );
        assert_eq!(bank.get_balance(&recipient), balance_after_checkpoint + 100);
    }

    #[test]
    fn test_upgradeable_loader_batch_rotates_bank() {
        let fee_payer = Keypair::new();
        let bank = create_test_bank();
        fund_account(&bank, &fee_payer.pubkey(), 10_000_000);
        let start_slot = bank.slot();
        let blockhash = bank.last_blockhash();
        let bank_forks = BankForks::new_rw_arc_ephemeral(bank);
        let client = create_client_with_delegated(bank_forks, vec![]);

        let ix = solana_instruction::Instruction {
            program_id: bpf_loader_upgradeable::id(),
            accounts: vec![],
            data: vec![u8::MAX],
        };
        let message = VersionedMessage::Legacy(Message::new_with_blockhash(
            &[ix],
            Some(&fee_payer.pubkey()),
            &blockhash,
        ));
        let tx = VersionedTransaction::try_new(message, &[&fee_payer]).unwrap();

        <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
            &client,
            vec![bincode::serialize(&tx).unwrap()],
            &SendTransactionServiceStats::default(),
        );

        assert_eq!(client.bank().slot(), start_slot + 1);
    }

    #[test]
    fn test_send_transactions_in_batch_rejects_expired_recent_blockhash() {
        let fee_payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let mut bank = create_test_bank();
        fund_account(&bank, &fee_payer.pubkey(), 10_000_000);

        let old_blockhash = bank.last_blockhash();
        let tx = create_transfer_tx(&fee_payer, fee_payer.pubkey(), recipient, old_blockhash);
        let signature = tx.signatures[0];

        // ER slots are shorter than L1 slots, so keep Solana's processing-age
        // window in wall-clock time rather than raw slot count.
        assert_eq!(
            crate::DEFAULT_ER_SLOT_DURATION,
            std::time::Duration::from_millis(50)
        );
        let recent_blockhash_max_age =
            crate::er_recent_blockhash_max_age_for_slot_duration(crate::DEFAULT_ER_SLOT_DURATION);
        bank.configure_er(
            &crate::EphemeralRollupSettings::zero_fee_structure(),
            recent_blockhash_max_age,
        );
        assert_eq!(crate::DEFAULT_ER_TRANSACTION_MAX_AGE, 900);
        assert_eq!(recent_blockhash_max_age, 1800);
        for _ in 0..=crate::DEFAULT_ER_TRANSACTION_MAX_AGE {
            bank.register_unique_recent_blockhash_for_test();
        }
        assert!(bank.is_hash_valid_for_age(&old_blockhash, usize::MAX));
        assert!(!bank.is_hash_valid_for_age(&old_blockhash, crate::DEFAULT_ER_TRANSACTION_MAX_AGE,));

        let bank_forks = BankForks::new_rw_arc(bank);
        let bank = bank_forks.read().unwrap().root_bank();
        let er_history_store = Arc::new(ErHistoryStore::default());
        let client = create_client_with_history(bank_forks, vec![], er_history_store.clone());

        <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
            &client,
            vec![bincode::serialize(&tx).unwrap()],
            &SendTransactionServiceStats::default(),
        );

        assert_eq!(bank.get_balance(&recipient), 0);
        er_history_store.finalize_slot(&bank);
        let status = er_history_store
            .get_signature_status(&signature)
            .expect("expired tx should be recorded in ER history");
        assert_eq!(
            status.err,
            Some(solana_transaction::TransactionError::BlockhashNotFound),
        );
    }

    #[test]
    fn test_send_transactions_in_batch_records_expired_blockhash_and_executes_valid_siblings() {
        let expired_fee_payer = Keypair::new();
        let valid_fee_payer = Keypair::new();
        let expired_recipient = Pubkey::new_unique();
        let valid_recipient = Pubkey::new_unique();
        let mut bank = create_test_bank();
        fund_account(&bank, &expired_fee_payer.pubkey(), 10_000_000);
        fund_account(&bank, &valid_fee_payer.pubkey(), 10_000_000);

        let old_blockhash = bank.last_blockhash();
        let expired_tx = create_transfer_tx(
            &expired_fee_payer,
            expired_fee_payer.pubkey(),
            expired_recipient,
            old_blockhash,
        );
        let expired_signature = expired_tx.signatures[0];

        let recent_blockhash_max_age =
            crate::er_recent_blockhash_max_age_for_slot_duration(crate::DEFAULT_ER_SLOT_DURATION);
        bank.configure_er(
            &crate::EphemeralRollupSettings::zero_fee_structure(),
            recent_blockhash_max_age,
        );
        for _ in 0..=crate::DEFAULT_ER_TRANSACTION_MAX_AGE {
            bank.register_unique_recent_blockhash_for_test();
        }
        assert!(!bank.is_hash_valid_for_age(&old_blockhash, crate::DEFAULT_ER_TRANSACTION_MAX_AGE,));

        let valid_tx = create_transfer_tx(
            &valid_fee_payer,
            valid_fee_payer.pubkey(),
            valid_recipient,
            bank.last_blockhash(),
        );
        let valid_signature = valid_tx.signatures[0];

        let bank_forks = BankForks::new_rw_arc(bank);
        let bank = bank_forks.read().unwrap().root_bank();
        let er_history_store = Arc::new(ErHistoryStore::default());
        let client = create_client_with_history(bank_forks, vec![], er_history_store.clone());

        <EphemeralTransactionClient as TransactionClient>::send_transactions_in_batch(
            &client,
            vec![
                bincode::serialize(&expired_tx).unwrap(),
                bincode::serialize(&valid_tx).unwrap(),
            ],
            &SendTransactionServiceStats::default(),
        );

        assert_eq!(bank.get_balance(&expired_recipient), 0);
        assert_eq!(bank.get_balance(&valid_recipient), 1_000_000);
        er_history_store.finalize_slot(&bank);

        let expired_status = er_history_store
            .get_signature_status(&expired_signature)
            .expect("expired tx should be recorded in ER history");
        assert_eq!(
            expired_status.err,
            Some(solana_transaction::TransactionError::BlockhashNotFound),
        );
        let valid_status = er_history_store
            .get_signature_status(&valid_signature)
            .expect("valid sibling tx should be recorded in ER history");
        assert_eq!(valid_status.err, None);
    }

    #[test]
    fn test_record_transaction_history_preserves_logs_cpi_and_return_data() {
        let fee_payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[
            (fee_payer.pubkey(), 10_000_000),
            (recipient, 1_000_000),
        ]);
        let er_history_store = Arc::new(ErHistoryStore::default());
        let client = create_client_with_history(bank_forks, vec![], er_history_store.clone());

        let blockhash = bank.last_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &[solana_system_interface::instruction::transfer(
                &fee_payer.pubkey(),
                &recipient,
                1,
            )],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            blockhash,
        );
        let tx = VersionedTransaction::from(tx);
        let signature = tx.signatures[0];

        let expected_logs = vec![
            "Program 11111111111111111111111111111111 invoke [1]".to_string(),
            "Program 11111111111111111111111111111111 success".to_string(),
        ];
        let expected_inner = vec![vec![]];
        let expected_return_data = TransactionReturnData {
            program_id: Pubkey::new_unique(),
            data: vec![0xAA, 0xBB, 0xCC],
        };

        client.record_transaction_history_for_batch(
            &bank,
            std::slice::from_ref(&tx),
            &[Ok(
                solana_svm::transaction_commit_result::CommittedTransaction {
                    status: Ok(()),
                    log_messages: Some(expected_logs.clone()),
                    inner_instructions: Some(expected_inner.clone()),
                    return_data: Some(expected_return_data.clone()),
                    executed_units: 321,
                    fee_details: FeeDetails::new(5_000, 0),
                    loaded_account_stats: TransactionLoadedAccountsStats::default(),
                    fee_payer_post_balance: Some(9_995_000),
                },
            )],
            None,
        );

        er_history_store.finalize_slot(&bank);
        let recorded = er_history_store
            .get_transaction(
                &signature,
                solana_rpc_client_types::config::CommitmentConfig::confirmed(),
            )
            .expect("ER history should contain transaction");
        let meta = recorded
            .tx_with_meta
            .get_status_meta()
            .expect("transaction status meta should exist");

        let expected_inner = expected_inner
            .into_iter()
            .enumerate()
            .map(
                |(index, instructions)| solana_transaction_status::InnerInstructions {
                    index: index as u8,
                    instructions: instructions
                        .into_iter()
                        .map(|info| solana_transaction_status::InnerInstruction {
                            stack_height: Some(u32::from(info.stack_height)),
                            instruction: info.instruction,
                        })
                        .collect(),
                },
            )
            .filter(|inner| !inner.instructions.is_empty())
            .collect::<Vec<_>>();

        assert_eq!(meta.log_messages.as_ref(), Some(&expected_logs));
        assert_eq!(meta.inner_instructions.as_ref(), Some(&expected_inner));
        assert_eq!(meta.return_data.as_ref(), Some(&expected_return_data));
        assert_eq!(meta.compute_units_consumed, Some(321));
    }

    #[test]
    fn test_mark_writable_as_touched_includes_loaded_addresses() {
        let fee_payer = Keypair::new();
        let loaded_address = Pubkey::new_unique();
        let address_table_key = Pubkey::new_unique();
        let touched = RwLock::new(HashSet::new());

        use solana_genesis_config::GenesisConfig;
        let genesis_config = GenesisConfig::new(&[], &[]);
        let bank = Bank::new_for_tests(&genesis_config);
        let address_table_state = AddressLookupTable {
            meta: LookupTableMeta {
                last_extended_slot_start_index: 1,
                ..LookupTableMeta::default()
            },
            addresses: Cow::Owned(vec![loaded_address]),
        };
        let address_table_data = Arc::new(address_table_state.serialize_for_tests().unwrap());
        let address_table_account = AccountSharedData::create_from_existing_shared_data(
            bank.get_minimum_balance_for_rent_exemption(address_table_data.len()),
            address_table_data,
            address_lookup_table::program::id(),
            false,
            0,
        );
        bank.store_account(&address_table_key, &address_table_account);
        bank.freeze();
        let bank = Bank::new_from_parent(Arc::new(bank), SlotLeader::new_unique(), 1);
        assert!(bank.get_account(&address_table_key).is_some());

        let tx = VersionedTransaction::try_new(
            VersionedMessage::V0(v0::Message {
                header: MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 0,
                },
                recent_blockhash: solana_hash::Hash::default(),
                account_keys: vec![fee_payer.pubkey()],
                instructions: vec![],
                address_table_lookups: vec![MessageAddressTableLookup {
                    account_key: address_table_key,
                    writable_indexes: vec![0],
                    readonly_indexes: vec![],
                }],
            }),
            &[&fee_payer],
        )
        .unwrap();

        EphemeralTransactionClient::mark_writable_as_touched_for_batch(&bank, &[tx], &touched);

        assert!(
            touched.read().unwrap().contains(&loaded_address),
            "writable loaded addresses must be marked touched after execution"
        );
    }

    #[test]
    fn test_record_transaction_history_preserves_loaded_addresses() {
        let fee_payer = Keypair::new();
        let loaded_address = Pubkey::new_unique();

        use solana_genesis_config::GenesisConfig;
        let genesis_config = GenesisConfig::new(&[], &[]);
        let root_bank = Bank::new_for_tests(&genesis_config);
        let fee_payer_account = AccountSharedData::new(10_000_000, 0, &system_program::id());
        root_bank.store_account(&fee_payer.pubkey(), &fee_payer_account);

        let address_table_key = Pubkey::new_unique();
        let address_table_state = AddressLookupTable {
            meta: LookupTableMeta {
                last_extended_slot_start_index: 1,
                ..LookupTableMeta::default()
            },
            addresses: Cow::Owned(vec![loaded_address]),
        };
        let address_table_data = Arc::new(address_table_state.serialize_for_tests().unwrap());
        let address_table_account = AccountSharedData::create_from_existing_shared_data(
            root_bank.get_minimum_balance_for_rent_exemption(address_table_data.len()),
            address_table_data,
            address_lookup_table::program::id(),
            false,
            0,
        );
        root_bank.store_account(&address_table_key, &address_table_account);
        root_bank.freeze();
        let bank = Bank::new_from_parent(Arc::new(root_bank), SlotLeader::new_unique(), 1);
        let bank_forks = BankForks::new_rw_arc(bank);
        let bank = bank_forks.read().unwrap().root_bank();

        let er_history_store = Arc::new(ErHistoryStore::default());
        let client = create_client_with_history(bank_forks, vec![], er_history_store.clone());

        let tx = VersionedTransaction::try_new(
            VersionedMessage::V0(v0::Message {
                header: MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 0,
                },
                recent_blockhash: bank.last_blockhash(),
                account_keys: vec![fee_payer.pubkey()],
                instructions: vec![],
                address_table_lookups: vec![MessageAddressTableLookup {
                    account_key: address_table_key,
                    writable_indexes: vec![0],
                    readonly_indexes: vec![],
                }],
            }),
            &[&fee_payer],
        )
        .unwrap();
        let signature = tx.signatures[0];

        client.record_transaction_history_for_batch(
            &bank,
            std::slice::from_ref(&tx),
            &[Ok(
                solana_svm::transaction_commit_result::CommittedTransaction {
                    status: Ok(()),
                    log_messages: None,
                    inner_instructions: None,
                    return_data: None,
                    executed_units: 1,
                    fee_details: FeeDetails::new(5_000, 0),
                    loaded_account_stats: TransactionLoadedAccountsStats::default(),
                    fee_payer_post_balance: Some(0),
                },
            )],
            None,
        );
        er_history_store.finalize_slot(&bank);

        let recorded = er_history_store
            .get_transaction(
                &signature,
                solana_rpc_client_types::config::CommitmentConfig::confirmed(),
            )
            .expect("ER history should contain transaction");
        let meta = recorded.tx_with_meta.get_status_meta().unwrap();
        assert_eq!(meta.loaded_addresses.writable, vec![loaded_address]);
        assert!(meta.loaded_addresses.readonly.is_empty());
    }

    #[test]
    fn test_allowed_transaction_passes() {
        // Set delegated_accounts = {A, B}
        // Build a transaction that writes to A and B. Verify allowed.
        let delegated_a = Pubkey::new_unique();
        let delegated_b = Pubkey::new_unique();

        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[
            (delegated_a, 10_000_000),
            (delegated_b, 10_000_000),
        ]);

        let client = create_client_with_delegated(bank_forks, vec![delegated_a, delegated_b]);

        // Create a keypair that we'll use as both fee payer and source
        let fee_payer = Keypair::new();
        let tx = create_transfer_tx(
            &fee_payer,
            fee_payer.pubkey(),
            delegated_b,
            bank.last_blockhash(),
        );

        assert!(EphemeralTransactionClient::is_transaction_allowed_on_bank(
            &bank,
            &tx,
            &client.delegated_accounts.read().unwrap(),
            &HashSet::new()
        ));
    }

    #[test]
    fn test_disallowed_transaction_rejected() {
        // Set delegated_accounts = {A}
        // Build a transaction that writes to A and C (C exists on L1, not delegated)
        // Verify rejected.
        let delegated_a = Pubkey::new_unique();
        let non_delegated_c = Pubkey::new_unique();

        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[
            (delegated_a, 10_000_000),
            (non_delegated_c, 10_000_000), // Exists on L1, not delegated
        ]);

        let client = create_client_with_delegated(bank_forks, vec![delegated_a]);

        // Create a new keypair to use as fee payer and source
        let fee_payer = Keypair::new();
        // Transfer from fee_payer to non_delegated_c (C exists on L1, not delegated)
        let tx = create_transfer_tx(
            &fee_payer,
            fee_payer.pubkey(),
            non_delegated_c,
            bank.last_blockhash(),
        );

        assert!(!EphemeralTransactionClient::is_transaction_allowed_on_bank(
            &bank,
            &tx,
            &client.delegated_accounts.read().unwrap(),
            &HashSet::new()
        ));
    }

    #[test]
    fn test_read_only_non_delegated_allowed() {
        // Note: In Solana, all accounts in the transaction are writable in practice.
        // This test verifies that the fee payer (which signs) is always allowed.
        let delegated_a = Pubkey::new_unique();

        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[(delegated_a, 10_000_000)]);

        let client = create_client_with_delegated(bank_forks, vec![delegated_a]);

        let fee_payer = Keypair::new();
        // Self-transfer from fee_payer to fee_payer - only fee_payer is in tx, which is allowed
        let tx = create_transfer_tx(
            &fee_payer,
            fee_payer.pubkey(),
            fee_payer.pubkey(),
            bank.last_blockhash(),
        );

        // Fee payer should always be allowed
        assert!(EphemeralTransactionClient::is_transaction_allowed_on_bank(
            &bank,
            &tx,
            &client.delegated_accounts.read().unwrap(),
            &HashSet::new()
        ));
    }

    #[test]
    fn test_system_program_always_allowed() {
        // System program should always be allowed
        let delegated_a = Pubkey::new_unique();

        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[(delegated_a, 10_000_000)]);

        let client = create_client_with_delegated(bank_forks, vec![delegated_a]);

        let fee_payer = Keypair::new();
        // Transfer to system program (should be allowed)
        let tx = create_transfer_tx(
            &fee_payer,
            fee_payer.pubkey(),
            system_program::id(),
            bank.last_blockhash(),
        );

        // System program should always be allowed
        assert!(EphemeralTransactionClient::is_transaction_allowed_on_bank(
            &bank,
            &tx,
            &client.delegated_accounts.read().unwrap(),
            &HashSet::new()
        ));
    }

    #[test]
    fn test_empty_delegation_allows_all() {
        // Set delegated_accounts = {}
        // Build any transaction. Verify allowed (unrestricted mode).
        let some_account = Pubkey::new_unique();
        let receiver = Pubkey::new_unique();

        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[
            (some_account, 10_000_000),
            (receiver, 10_000_000),
        ]);

        // Empty delegation set
        let client = create_client_with_delegated(bank_forks, vec![]);

        // Create a new keypair to use as fee payer and source
        let fee_payer = Keypair::new();
        // Transfer from fee_payer to receiver (both not delegated)
        let tx = create_transfer_tx(
            &fee_payer,
            fee_payer.pubkey(),
            receiver,
            bank.last_blockhash(),
        );

        // Empty delegation set = unrestricted mode, all allowed
        assert!(EphemeralTransactionClient::is_transaction_allowed_on_bank(
            &bank,
            &tx,
            &client.delegated_accounts.read().unwrap(),
            &HashSet::new()
        ));
    }

    #[test]
    fn test_fee_payer_auto_allowed() {
        // Fee payer (index 0) should always be allowed
        let delegated_a = Pubkey::new_unique();

        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[(delegated_a, 10_000_000)]);

        let client = create_client_with_delegated(bank_forks, vec![delegated_a]);

        // Create a keypair that will be both fee payer and receiver (both the same)
        let fee_payer = Keypair::new();
        // Self-transfer from fee_payer to fee_payer (fee_payer is new so allowed)
        let tx = create_transfer_tx(
            &fee_payer,
            fee_payer.pubkey(),
            fee_payer.pubkey(),
            bank.last_blockhash(),
        );

        // Fee payer should always be allowed
        assert!(EphemeralTransactionClient::is_transaction_allowed_on_bank(
            &bank,
            &tx,
            &client.delegated_accounts.read().unwrap(),
            &HashSet::new()
        ));
    }

    #[test]
    fn test_new_account_creation_allowed() {
        // Set delegated_accounts = {A}
        // Build a transaction that writes to a new account D (doesn't exist on L1).
        // Verify allowed - new accounts can be created.
        let delegated_a = Pubkey::new_unique();

        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[
            (delegated_a, 10_000_000),
            // No other accounts - any new key is a "new account"
        ]);

        let client = create_client_with_delegated(bank_forks, vec![delegated_a]);

        let fee_payer = Keypair::new();
        let new_account = Pubkey::new_unique(); // New account that doesn't exist on L1

        let tx = create_transfer_tx(
            &fee_payer,
            fee_payer.pubkey(),
            new_account,
            bank.last_blockhash(),
        );

        // Should be allowed because new_account doesn't exist on L1
        assert!(EphemeralTransactionClient::is_transaction_allowed_on_bank(
            &bank,
            &tx,
            &client.delegated_accounts.read().unwrap(),
            &HashSet::new()
        ));
    }

    #[test]
    fn test_unresolvable_alt_rejected() {
        let fee_payer = Keypair::new();
        let delegated_a = Pubkey::new_unique();
        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[
            (fee_payer.pubkey(), 10_000_000),
            (delegated_a, 10_000_000),
        ]);
        let client = create_client_with_delegated(bank_forks, vec![delegated_a]);

        let tx = VersionedTransaction::try_new(
            VersionedMessage::V0(v0::Message {
                header: MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 0,
                },
                recent_blockhash: bank.last_blockhash(),
                account_keys: vec![fee_payer.pubkey()],
                instructions: vec![],
                address_table_lookups: vec![MessageAddressTableLookup {
                    account_key: Pubkey::new_unique(),
                    writable_indexes: vec![0],
                    readonly_indexes: vec![],
                }],
            }),
            &[&fee_payer],
        )
        .unwrap();

        assert!(!EphemeralTransactionClient::is_transaction_allowed_on_bank(
            &bank,
            &tx,
            &client.delegated_accounts.read().unwrap(),
            &HashSet::new()
        ));
    }

    #[test]
    fn test_writable_alt_non_delegated_existing_account_rejected() {
        let fee_payer = Keypair::new();
        let delegated_a = Pubkey::new_unique();
        let existing_non_delegated = Pubkey::new_unique();

        use solana_genesis_config::GenesisConfig;
        let genesis_config = GenesisConfig::new(&[], &[]);
        let root_bank = Bank::new_for_tests(&genesis_config);
        fund_account(&root_bank, &fee_payer.pubkey(), 10_000_000);
        fund_account(&root_bank, &delegated_a, 10_000_000);
        fund_account(&root_bank, &existing_non_delegated, 10_000_000);

        let address_table_key = Pubkey::new_unique();
        let address_table_state = AddressLookupTable {
            meta: LookupTableMeta {
                last_extended_slot_start_index: 1,
                ..LookupTableMeta::default()
            },
            addresses: Cow::Owned(vec![existing_non_delegated]),
        };
        let address_table_data = Arc::new(address_table_state.serialize_for_tests().unwrap());
        let address_table_account = AccountSharedData::create_from_existing_shared_data(
            root_bank.get_minimum_balance_for_rent_exemption(address_table_data.len()),
            address_table_data,
            address_lookup_table::program::id(),
            false,
            0,
        );
        root_bank.store_account(&address_table_key, &address_table_account);
        root_bank.freeze();
        let bank = Bank::new_from_parent(Arc::new(root_bank), SlotLeader::new_unique(), 1);
        let bank_forks = BankForks::new_rw_arc(bank);
        let bank = bank_forks.read().unwrap().root_bank();
        let client = create_client_with_delegated(bank_forks, vec![delegated_a]);

        let tx = VersionedTransaction::try_new(
            VersionedMessage::V0(v0::Message {
                header: MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 0,
                },
                recent_blockhash: bank.last_blockhash(),
                account_keys: vec![fee_payer.pubkey()],
                instructions: vec![],
                address_table_lookups: vec![MessageAddressTableLookup {
                    account_key: address_table_key,
                    writable_indexes: vec![0],
                    readonly_indexes: vec![],
                }],
            }),
            &[&fee_payer],
        )
        .unwrap();

        assert!(!EphemeralTransactionClient::is_transaction_allowed_on_bank(
            &bank,
            &tx,
            &client.delegated_accounts.read().unwrap(),
            &HashSet::new()
        ));
    }

    #[test]
    fn test_non_delegated_existing_account_rejected() {
        // Set delegated_accounts = {A}
        // Build a transaction that writes to B (exists on L1, not delegated)
        // Verify rejected.
        let delegated_a = Pubkey::new_unique();
        let existing_non_delegated = Pubkey::new_unique();

        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[
            (delegated_a, 10_000_000),
            (existing_non_delegated, 10_000_000),
        ]);

        let client = create_client_with_delegated(bank_forks, vec![delegated_a]);

        // Create a new keypair to use as fee payer and source
        let fee_payer = Keypair::new();
        // Transfer from fee_payer to existing_non_delegated (exists on L1, not delegated)
        let tx = create_transfer_tx(
            &fee_payer,
            fee_payer.pubkey(),
            existing_non_delegated,
            bank.last_blockhash(),
        );

        // Should be rejected because existing_non_delegated exists on L1 and is not delegated
        assert!(!EphemeralTransactionClient::is_transaction_allowed_on_bank(
            &bank,
            &tx,
            &client.delegated_accounts.read().unwrap(),
            &HashSet::new()
        ));
    }

    #[test]
    fn test_failed_transaction_recorded_in_er_history() {
        // Regression: a transaction that fails execution (e.g. expired blockhash)
        // must still be recorded in ER history so that getSignatureStatuses
        // and getTransaction return the error instead of null.
        let fee_payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[
            (fee_payer.pubkey(), 10_000_000),
            (recipient, 1_000_000),
        ]);
        let er_history_store = Arc::new(ErHistoryStore::default());
        let client = create_client_with_history(bank_forks, vec![], er_history_store.clone());

        // Build a tx with a fabricated (expired) blockhash
        let fake_blockhash = solana_hash::Hash::new_unique();
        let tx = Transaction::new_signed_with_payer(
            &[solana_system_interface::instruction::transfer(
                &fee_payer.pubkey(),
                &recipient,
                1,
            )],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            fake_blockhash,
        );
        let tx = VersionedTransaction::from(tx);
        let signature = tx.signatures[0];

        // Simulate a pre-execution failure (e.g. BlockhashNotFound) via
        // record_failed_transaction, which is the path taken when
        // prepare_entry_batch returns an error.
        client.record_failed_transaction(
            &bank,
            tx,
            solana_transaction::TransactionError::BlockhashNotFound,
        );

        // The signature must be findable in ER history
        er_history_store.finalize_slot(&bank);
        let status = er_history_store
            .get_signature_status(&signature)
            .expect("failed tx should be recorded in ER history");
        assert_eq!(
            status.err,
            Some(solana_transaction::TransactionError::BlockhashNotFound),
            "status should carry BlockhashNotFound error"
        );

        // Also verify via getTransaction
        let recorded = er_history_store
            .get_transaction(
                &signature,
                solana_rpc_client_types::config::CommitmentConfig::confirmed(),
            )
            .expect("failed tx should be retrievable via getTransaction");
        let meta = recorded
            .tx_with_meta
            .get_status_meta()
            .expect("failed tx should have status meta");
        assert_eq!(
            meta.status,
            Err(solana_transaction::TransactionError::BlockhashNotFound),
            "failed tx meta status should be BlockhashNotFound"
        );
    }

    #[test]
    fn test_commit_error_transaction_recorded_in_er_history() {
        // Regression: a transaction that fails during commit (not just pre-execution)
        // must also be recorded in ER history with its error.
        let fee_payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let (bank, bank_forks) = create_test_bank_forks_with_accounts(&[
            (fee_payer.pubkey(), 10_000_000),
            (recipient, 1_000_000),
        ]);
        let er_history_store = Arc::new(ErHistoryStore::default());
        let client = create_client_with_history(bank_forks, vec![], er_history_store.clone());

        let blockhash = bank.last_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &[solana_system_interface::instruction::transfer(
                &fee_payer.pubkey(),
                &recipient,
                1,
            )],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            blockhash,
        );
        let tx = VersionedTransaction::from(tx);
        let signature = tx.signatures[0];

        // Simulate a commit-result error (e.g. insufficient funds) directly
        client.record_transaction_history_for_batch(
            &bank,
            std::slice::from_ref(&tx),
            &[Err(
                solana_transaction::TransactionError::InsufficientFundsForRent { account_index: 0 },
            )],
            None,
        );

        er_history_store.finalize_slot(&bank);
        let status = er_history_store
            .get_signature_status(&signature)
            .expect("commit-failed tx should be recorded in ER history");
        assert!(
            status.err.is_some(),
            "commit-failed tx status should carry an error"
        );
    }
}
