use {
    solana_account::AccountSharedData,
    solana_clock::{Slot, UnixTimestamp},
    solana_commitment_config::CommitmentConfig,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    solana_signature::Signature,
    solana_transaction_status::{
        ConfirmedBlock, ConfirmedTransactionStatusWithSignature,
        ConfirmedTransactionWithStatusMeta, TransactionConfirmationStatus, TransactionStatus,
        TransactionWithStatusMeta, VersionedTransactionWithStatusMeta,
    },
    std::{
        collections::{BTreeMap, HashMap, VecDeque},
        sync::{Arc, RwLock},
    },
};

fn slot_visible_at_commitment(slot_history: &ErSlotHistory, commitment: CommitmentConfig) -> bool {
    // Sonic: ER has a single local fork, so recorded slots are visible at
    // `confirmed`; only `finalized` waits for the slot advancer mark.
    if commitment.is_finalized() {
        slot_history.finalized
    } else {
        true
    }
}

#[derive(Default, Clone)]
struct ErSlotHistory {
    blockhash: Option<String>,
    previous_blockhash: Option<String>,
    parent_slot: Option<Slot>,
    block_height: Option<u64>,
    block_time: Option<UnixTimestamp>,
    finalized: bool,
    signatures: Vec<Signature>,
}

// Sonic: Full account values needed to reconstruct a supported replay witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErReplayAccountSnapshot {
    pub transaction_index: u32,
    pub key: Pubkey,
    pub pre_account: AccountSharedData,
    pub post_account: AccountSharedData,
    pub touched: bool,
}

// Sonic: Checkpoint-scoped execution material omitted from standard RPC metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErReplayCapture {
    pub reexecution_snapshot: Option<Vec<u8>>,
    pub accounts: Vec<ErReplayAccountSnapshot>,
    pub loaded_accounts_data_size: u64,
    pub transaction_fee: u64,
    pub prioritization_fee: u64,
}

/// Slim performance sample for ER, mapped 1:1 onto `RpcPerfSample`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErPerfSample {
    pub slot: Slot,
    pub num_transactions: u64,
    pub num_non_vote_transactions: u64,
    pub num_slots: u64,
    pub sample_period_secs: u16,
}

/// Maximum number of non-empty ER slots retained by default.
pub const DEFAULT_MAX_RETAINED_SLOTS: usize = 10_000;
/// Maximum number of checkpoint replay captures retained by default.
pub const DEFAULT_MAX_REPLAY_CAPTURES: usize = 256;
#[derive(Default)]
struct ErHistoryInner {
    slots: BTreeMap<Slot, ErSlotHistory>,
    transactions: HashMap<Signature, ConfirmedTransactionWithStatusMeta>,
    replay_captures: HashMap<Signature, ErReplayCapture>,
    replay_capture_order: VecDeque<Signature>,
}

/// Observes committed ER history without manufacturing native Blockstore entries.
pub trait ErHistoryObserver: Send + Sync {
    fn transaction_recorded(
        &self,
        bank: &Bank,
        transaction: &VersionedTransactionWithStatusMeta,
        index: u32,
    );
    fn slot_finalized(&self, bank: &Bank, transaction_count: u64);
    fn confirmed_slot_published(&self, _slot: u64) {}
}

pub struct ErHistoryStore {
    observer: RwLock<Option<Arc<dyn ErHistoryObserver>>>,
    inner: RwLock<ErHistoryInner>,
    max_retained_slots: usize,
    max_replay_captures: usize,
}

impl Default for ErHistoryStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_RETAINED_SLOTS)
    }
}

impl ErHistoryStore {
    pub fn new(max_retained_slots: usize) -> Self {
        Self::new_with_replay_limit(max_retained_slots, DEFAULT_MAX_REPLAY_CAPTURES)
    }

    pub fn new_with_replay_limit(max_retained_slots: usize, max_replay_captures: usize) -> Self {
        Self {
            observer: RwLock::new(None),
            inner: RwLock::new(ErHistoryInner::default()),
            max_retained_slots,
            max_replay_captures,
        }
    }

    /// Attach before accepting transactions so observers see a complete slot.
    pub fn set_observer(&self, observer: Arc<dyn ErHistoryObserver>) {
        *self.observer.write().unwrap() = Some(observer);
    }

    fn populate_slot_from_bank(slot_history: &mut ErSlotHistory, bank: &Bank) {
        slot_history.blockhash = Some(bank.last_blockhash().to_string());
        slot_history.previous_blockhash = Some(bank.parent_hash().to_string());
        slot_history.parent_slot = Some(bank.parent_slot());
        slot_history.block_height = Some(bank.block_height());
        slot_history.block_time = slot_history
            .block_time
            .or(Some(bank.clock().unix_timestamp));
    }

    pub fn record_transaction(
        &self,
        bank: &Bank,
        transaction: VersionedTransactionWithStatusMeta,
    ) -> Option<u32> {
        let signature = transaction.transaction.signatures.first().copied()?;
        let mut inner = self.inner.write().unwrap();

        if let Some(existing) = inner.transactions.get(&signature) {
            return Some(existing.index);
        }

        let observer = self.observer.read().unwrap().clone();
        let observed_transaction = observer.as_ref().map(|_| transaction.clone());
        let slot = bank.slot();
        let slot_history = inner.slots.entry(slot).or_default();
        Self::populate_slot_from_bank(slot_history, bank);
        let index = slot_history.signatures.len() as u32;
        let block_time = slot_history.block_time;
        slot_history.signatures.push(signature);

        inner.transactions.insert(
            signature,
            ConfirmedTransactionWithStatusMeta {
                slot,
                tx_with_meta: TransactionWithStatusMeta::Complete(transaction),
                block_time,
                index,
            },
        );
        self.prune_excess_slots(&mut inner);
        drop(inner);
        if let Some((observer, transaction)) = observer.zip(observed_transaction) {
            observer.transaction_recorded(bank, &transaction, index);
        }

        Some(index)
    }

    fn prune_excess_slots(&self, inner: &mut ErHistoryInner) {
        while inner.slots.len() > self.max_retained_slots {
            let Some(slot) = inner.slots.keys().next().copied() else {
                break;
            };
            if let Some(slot_history) = inner.slots.remove(&slot) {
                for signature in slot_history.signatures {
                    inner.transactions.remove(&signature);
                    inner.replay_captures.remove(&signature);
                }
                inner
                    .replay_capture_order
                    .retain(|signature| inner.replay_captures.contains_key(signature));
            }
        }
    }

    // Sonic: Replay captures are immutable, bounded, and only accepted for
    // successful transactions already present in ER history.
    pub fn record_replay_capture(&self, signature: Signature, capture: ErReplayCapture) -> bool {
        if capture.reexecution_snapshot.as_ref().is_some_and(|bytes| {
            bytes.len() > solana_runtime::bank::er_replay::MAX_ER_REPLAY_SNAPSHOT_BYTES
        }) {
            return false;
        }
        let mut inner = self.inner.write().unwrap();
        let Some(transaction) = inner.transactions.get(&signature) else {
            return false;
        };
        if transaction
            .tx_with_meta
            .get_status_meta()
            .is_none_or(|meta| meta.status.is_err())
        {
            return false;
        }
        if let Some(existing) = inner.replay_captures.get(&signature) {
            return existing == &capture;
        }
        inner.replay_captures.insert(signature, capture);
        inner.replay_capture_order.push_back(signature);
        while inner.replay_capture_order.len() > self.max_replay_captures {
            if let Some(expired) = inner.replay_capture_order.pop_front() {
                inner.replay_captures.remove(&expired);
            }
        }
        true
    }

    pub fn get_replay_capture(
        &self,
        signature: &Signature,
        commitment: CommitmentConfig,
    ) -> Option<ErReplayCapture> {
        let inner = self.inner.read().unwrap();
        let transaction = inner.transactions.get(signature)?;
        let slot_history = inner.slots.get(&transaction.slot)?;
        if !slot_visible_at_commitment(slot_history, commitment) {
            return None;
        }
        inner.replay_captures.get(signature).cloned()
    }

    pub fn finalize_slot(&self, bank: &Bank) {
        let slot = bank.slot();
        let mut inner = self.inner.write().unwrap();
        let Some(slot_history) = inner.slots.get_mut(&slot) else {
            return;
        };
        Self::populate_slot_from_bank(slot_history, bank);
        let notify = !slot_history.finalized;
        slot_history.finalized = true;
        let transaction_count = slot_history.signatures.len() as u64;

        let block_time = slot_history.block_time;
        let signatures = slot_history.signatures.clone();
        for signature in signatures {
            if let Some(transaction) = inner.transactions.get_mut(&signature) {
                transaction.block_time = block_time;
            }
        }
        self.prune_excess_slots(&mut inner);
        drop(inner);
        if notify && let Some(observer) = self.observer.read().unwrap().clone() {
            observer.slot_finalized(bank, transaction_count);
        }
    }

    pub fn notify_confirmed_slot_published(&self, slot: u64) {
        if let Some(observer) = self.observer.read().unwrap().clone() {
            observer.confirmed_slot_published(slot);
        }
    }

    pub fn get_transaction(
        &self,
        signature: &Signature,
        commitment: CommitmentConfig,
    ) -> Option<ConfirmedTransactionWithStatusMeta> {
        let inner = self.inner.read().unwrap();
        let transaction = inner.transactions.get(signature)?.clone();
        let slot_history = inner.slots.get(&transaction.slot)?;

        if !slot_visible_at_commitment(slot_history, commitment) {
            return None;
        }

        Some(transaction)
    }

    pub fn get_signature_status(&self, signature: &Signature) -> Option<TransactionStatus> {
        let inner = self.inner.read().unwrap();
        let transaction = inner.transactions.get(signature)?;
        let meta = transaction.tx_with_meta.get_status_meta()?;
        let finalized = inner
            .slots
            .get(&transaction.slot)
            .map(|slot| slot.finalized)
            .unwrap_or(false);
        let (confirmations, confirmation_status) = if finalized {
            (None, Some(TransactionConfirmationStatus::Finalized))
        } else {
            (Some(0), Some(TransactionConfirmationStatus::Confirmed))
        };
        let status = meta.status.clone();
        let err = status.clone().err();

        Some(TransactionStatus {
            slot: transaction.slot,
            confirmations,
            status,
            err,
            confirmation_status,
        })
    }

    pub fn get_block(&self, slot: Slot, commitment: CommitmentConfig) -> Option<ConfirmedBlock> {
        let inner = self.inner.read().unwrap();
        let slot_history = inner.slots.get(&slot)?;
        if !slot_visible_at_commitment(slot_history, commitment) {
            return None;
        }

        Some(ConfirmedBlock {
            previous_blockhash: slot_history.previous_blockhash.clone().unwrap_or_default(),
            blockhash: slot_history.blockhash.clone().unwrap_or_default(),
            parent_slot: slot_history.parent_slot.unwrap_or_default(),
            transactions: slot_history
                .signatures
                .iter()
                .filter_map(|signature| inner.transactions.get(signature))
                .map(|transaction| transaction.tx_with_meta.clone())
                .collect(),
            rewards: vec![],
            num_partitions: None,
            block_time: slot_history.block_time,
            block_height: slot_history.block_height,
        })
    }

    pub fn get_blocks(
        &self,
        start_slot: Slot,
        end_slot: Slot,
        commitment: CommitmentConfig,
    ) -> Vec<Slot> {
        let inner = self.inner.read().unwrap();
        inner
            .slots
            .range(start_slot..=end_slot)
            .filter(|(_, slot_history)| slot_visible_at_commitment(slot_history, commitment))
            .map(|(slot, _)| *slot)
            .collect()
    }

    pub fn get_blocks_with_limit(
        &self,
        start_slot: Slot,
        limit: usize,
        commitment: CommitmentConfig,
    ) -> Vec<Slot> {
        let inner = self.inner.read().unwrap();
        inner
            .slots
            .range(start_slot..)
            .filter(|(_, slot_history)| slot_visible_at_commitment(slot_history, commitment))
            .map(|(slot, _)| *slot)
            .take(limit)
            .collect()
    }

    pub fn get_block_time(
        &self,
        slot: Slot,
        commitment: CommitmentConfig,
    ) -> Option<UnixTimestamp> {
        let inner = self.inner.read().unwrap();
        let slot_history = inner.slots.get(&slot)?;
        if !slot_visible_at_commitment(slot_history, commitment) {
            return None;
        }
        slot_history.block_time
    }

    pub fn get_first_available_block(&self) -> Option<Slot> {
        self.inner.read().unwrap().slots.keys().next().copied()
    }

    /// Synthesize `getRecentPerformanceSamples` data from finalized ER slots with transactions.
    /// Empty ER slots are intentionally not retained in memory, so samples report
    /// transaction-bearing slots only. Returns newest first, like Solana RPC.
    pub fn recent_performance_samples(
        &self,
        limit: usize,
        slot_duration_ms: u64,
    ) -> Vec<ErPerfSample> {
        if limit == 0 {
            return vec![];
        }
        let sample_period_secs: u16 = 60;
        let slot_duration_ms = slot_duration_ms.max(1);
        let slots_per_sample = ((sample_period_secs as u64 * 1000) / slot_duration_ms).max(1);

        let inner = self.inner.read().unwrap();
        // Walk finalized slots oldest -> newest, bucketed; then reverse for
        // newest-first output.
        let mut samples: Vec<ErPerfSample> = Vec::new();
        let mut bucket_start: Option<Slot> = None;
        let mut bucket_slot_count: u64 = 0;
        let mut bucket_tx_count: u64 = 0;
        let mut bucket_last_slot: Slot = 0;
        for (slot, slot_history) in inner.slots.iter() {
            if !slot_history.finalized {
                continue;
            }
            let start = *bucket_start.get_or_insert(*slot);
            if slot.saturating_sub(start) >= slots_per_sample {
                samples.push(ErPerfSample {
                    slot: bucket_last_slot,
                    num_transactions: bucket_tx_count,
                    num_non_vote_transactions: bucket_tx_count,
                    num_slots: bucket_slot_count,
                    sample_period_secs,
                });
                bucket_start = Some(*slot);
                bucket_slot_count = 0;
                bucket_tx_count = 0;
            }
            bucket_slot_count += 1;
            bucket_tx_count += slot_history.signatures.len() as u64;
            bucket_last_slot = *slot;
        }
        if bucket_slot_count > 0 {
            samples.push(ErPerfSample {
                slot: bucket_last_slot,
                num_transactions: bucket_tx_count,
                num_non_vote_transactions: bucket_tx_count,
                num_slots: bucket_slot_count,
                sample_period_secs,
            });
        }
        samples.reverse();
        samples.truncate(limit);
        samples
    }

    pub fn get_signatures_for_address(
        &self,
        address: &Pubkey,
        before: Option<Signature>,
        until: Option<Signature>,
        limit: usize,
        commitment: CommitmentConfig,
    ) -> std::result::Result<Vec<ConfirmedTransactionStatusWithSignature>, Signature> {
        let inner = self.inner.read().unwrap();
        let mut matches = inner
            .slots
            .iter()
            .rev()
            .filter(|(_, slot_history)| slot_visible_at_commitment(slot_history, commitment))
            .flat_map(|(_, slot_history)| slot_history.signatures.iter().rev())
            .filter_map(|signature| {
                let transaction = inner.transactions.get(signature)?;
                let versioned_transaction = match &transaction.tx_with_meta {
                    TransactionWithStatusMeta::Complete(transaction) => transaction,
                    TransactionWithStatusMeta::MissingMetadata(_) => return None,
                };
                let account_keys = versioned_transaction.account_keys();
                if !account_keys.iter().any(|key| key == address) {
                    return None;
                }
                let err = versioned_transaction.meta.status.clone().err();
                Some(ConfirmedTransactionStatusWithSignature {
                    signature: *signature,
                    slot: transaction.slot,
                    err,
                    memo: None,
                    block_time: transaction.block_time,
                    index: transaction.index,
                })
            })
            .collect::<Vec<_>>();

        let start_index = if let Some(before_signature) = before {
            matches
                .iter()
                .position(|entry| entry.signature == before_signature)
                .map(|index| index + 1)
                .ok_or(before_signature)?
        } else {
            0
        };

        let end_index = if let Some(until_signature) = until {
            matches
                .iter()
                .position(|entry| entry.signature == until_signature)
                .ok_or(until_signature)?
        } else {
            matches.len()
        };

        if start_index >= end_index {
            return Ok(vec![]);
        }

        matches.drain(..start_index);
        matches.truncate(end_index.saturating_sub(start_index));
        matches.truncate(limit);
        Ok(matches)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_keypair::{Keypair, Signer},
        solana_leader_schedule::SlotLeader,
        solana_message::{MessageHeader, VersionedMessage, v0},
        solana_runtime::genesis_utils::create_genesis_config,
        solana_system_interface::instruction as system_instruction,
        solana_transaction::{Transaction, versioned::VersionedTransaction},
        solana_transaction_status::TransactionStatusMeta,
        std::sync::Arc,
    };

    fn create_test_bank() -> Bank {
        let genesis_config = create_genesis_config(1_000_000).genesis_config;
        Bank::new_for_tests(&genesis_config)
    }

    fn create_test_tx(
        bank: &Bank,
        from: &Keypair,
        to: &Pubkey,
    ) -> VersionedTransactionWithStatusMeta {
        let tx = Transaction::new_signed_with_payer(
            &[system_instruction::transfer(&from.pubkey(), to, 1)],
            Some(&from.pubkey()),
            &[from],
            bank.last_blockhash(),
        );

        VersionedTransactionWithStatusMeta {
            transaction: VersionedTransaction::from(tx),
            meta: TransactionStatusMeta {
                status: Ok(()),
                fee: 5000,
                pre_balances: vec![],
                post_balances: vec![],
                inner_instructions: None,
                log_messages: None,
                pre_token_balances: None,
                post_token_balances: None,
                rewards: Some(vec![]),
                loaded_addresses: v0::LoadedAddresses::default(),
                return_data: None,
                compute_units_consumed: Some(0),
                cost_units: None,
            },
        }
    }

    #[test]
    fn test_er_history_observer_preserves_indices_metadata_and_freeze_boundary() {
        #[derive(Default)]
        struct Capture {
            transactions: std::sync::Mutex<Vec<(u32, TransactionStatusMeta)>>,
            finalized: std::sync::Mutex<Vec<(Slot, u64)>>,
        }
        impl ErHistoryObserver for Capture {
            fn transaction_recorded(
                &self,
                _bank: &Bank,
                transaction: &VersionedTransactionWithStatusMeta,
                index: u32,
            ) {
                self.transactions
                    .lock()
                    .unwrap()
                    .push((index, transaction.meta.clone()));
            }
            fn slot_finalized(&self, bank: &Bank, count: u64) {
                self.finalized.lock().unwrap().push((bank.slot(), count));
            }
        }
        let store = ErHistoryStore::default();
        let capture = Arc::new(Capture::default());
        store.set_observer(capture.clone());
        let bank = create_test_bank();
        let payer = Keypair::new();
        let mut transaction = create_test_tx(&bank, &payer, &Pubkey::new_unique());
        transaction.meta.log_messages = Some(vec!["Program data: AAAAAAAAAAA=".into()]);
        transaction.meta.inner_instructions = Some(vec![]);
        assert_eq!(
            store.record_transaction(&bank, transaction.clone()),
            Some(0)
        );
        assert_eq!(
            store.record_transaction(&bank, transaction.clone()),
            Some(0)
        );
        let mut failed = create_test_tx(&bank, &payer, &Pubkey::new_unique());
        failed.meta.status = Err(solana_transaction::TransactionError::AccountNotFound);
        assert_eq!(store.record_transaction(&bank, failed), Some(1));
        assert!(capture.finalized.lock().unwrap().is_empty());
        bank.freeze();
        store.finalize_slot(&bank);
        store.finalize_slot(&bank);
        let recorded = capture.transactions.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0], (0, transaction.meta));
        assert_eq!(recorded[1].0, 1);
        assert!(recorded[1].1.status.is_err());
        assert_eq!(*capture.finalized.lock().unwrap(), vec![(bank.slot(), 2)]);
    }

    #[test]
    fn test_block_queries_and_first_available_block() {
        let store = ErHistoryStore::default();
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();

        let bank0 = create_test_bank();
        let tx0 = create_test_tx(&bank0, &payer, &recipient);
        let sig0 = tx0.transaction.signatures[0];
        assert_eq!(store.record_transaction(&bank0, tx0), Some(0));
        let confirmed_block0 = store
            .get_block(bank0.slot(), CommitmentConfig::confirmed())
            .unwrap();
        assert_eq!(confirmed_block0.transactions.len(), 1);
        assert!(
            store
                .get_block(bank0.slot(), CommitmentConfig::finalized())
                .is_none()
        );
        store.finalize_slot(&bank0);

        let block0 = store
            .get_block(bank0.slot(), CommitmentConfig::finalized())
            .unwrap();
        assert_eq!(block0.blockhash, bank0.last_blockhash().to_string());
        assert_eq!(block0.transactions.len(), 1);
        assert_eq!(store.get_first_available_block(), Some(bank0.slot()));
        assert!(
            store
                .get_signature_status(&sig0)
                .unwrap()
                .confirmations
                .is_none()
        );

        let bank1 = Bank::new_from_parent(Arc::new(bank0), SlotLeader::new_unique(), 1);
        store.finalize_slot(&bank1);

        assert_eq!(
            store.get_blocks(0, 10, CommitmentConfig::finalized()),
            vec![0]
        );
        assert_eq!(
            store.get_blocks_with_limit(0, 1, CommitmentConfig::finalized()),
            vec![0]
        );
        assert_eq!(store.get_block_time(1, CommitmentConfig::finalized()), None);
    }

    #[test]
    fn test_recent_performance_samples_buckets_finalized_slots() {
        let store = ErHistoryStore::default();
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();

        // 6 finalized slots; with slot_duration=10s and 60s window we expect
        // 1 sample of 6 slots. Each slot has one tx.
        let bank0 = Arc::new(create_test_bank());
        let mut prev = bank0.clone();
        let tx = create_test_tx(&prev, &payer, &recipient);
        store.record_transaction(&prev, tx);
        store.finalize_slot(&prev);
        for slot in 1u64..6 {
            let bank = Arc::new(Bank::new_from_parent(
                prev.clone(),
                SlotLeader::new_unique(),
                slot,
            ));
            let tx = VersionedTransactionWithStatusMeta {
                transaction: VersionedTransaction {
                    signatures: vec![Signature::from([slot as u8 + 1; 64])],
                    ..create_test_tx(&bank, &payer, &recipient).transaction
                },
                meta: TransactionStatusMeta {
                    status: Ok(()),
                    fee: 5000,
                    pre_balances: vec![],
                    post_balances: vec![],
                    inner_instructions: None,
                    log_messages: None,
                    pre_token_balances: None,
                    post_token_balances: None,
                    rewards: Some(vec![]),
                    loaded_addresses: v0::LoadedAddresses::default(),
                    return_data: None,
                    compute_units_consumed: Some(0),
                    cost_units: None,
                },
            };
            store.record_transaction(&bank, tx);
            store.finalize_slot(&bank);
            prev = bank;
        }

        // 10s/slot -> 60s window -> 6 slots per bucket -> 1 sample.
        let samples = store.recent_performance_samples(10, 10_000);
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].num_slots, 6);
        assert_eq!(samples[0].num_transactions, 6);
        assert_eq!(samples[0].sample_period_secs, 60);

        // 30s/slot -> 60s window -> 2 slots per bucket -> 3 samples (newest
        // first).
        let samples = store.recent_performance_samples(10, 30_000);
        assert_eq!(samples.len(), 3);
        assert!(samples[0].slot > samples[1].slot);
        assert_eq!(samples.iter().map(|s| s.num_slots).sum::<u64>(), 6);

        // limit
        let samples = store.recent_performance_samples(2, 30_000);
        assert_eq!(samples.len(), 2);
    }

    #[test]
    fn test_get_signatures_for_address_filters() {
        let store = ErHistoryStore::default();
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();

        let bank0 = create_test_bank();
        let tx0 = create_test_tx(&bank0, &payer, &recipient);
        let sig0 = tx0.transaction.signatures[0];
        store.record_transaction(&bank0, tx0);
        store.finalize_slot(&bank0);

        let bank1 = Bank::new_from_parent(Arc::new(bank0), SlotLeader::new_unique(), 1);
        let tx1 = VersionedTransactionWithStatusMeta {
            transaction: VersionedTransaction {
                signatures: vec![Signature::from([0u8; 64])],
                ..create_test_tx(&bank1, &payer, &recipient).transaction
            },
            meta: TransactionStatusMeta {
                status: Ok(()),
                fee: 5000,
                pre_balances: vec![],
                post_balances: vec![],
                inner_instructions: None,
                log_messages: None,
                pre_token_balances: None,
                post_token_balances: None,
                rewards: Some(vec![]),
                loaded_addresses: v0::LoadedAddresses::default(),
                return_data: None,
                compute_units_consumed: Some(0),
                cost_units: None,
            },
        };
        let sig1 = tx1.transaction.signatures[0];
        store.record_transaction(&bank1, tx1);
        store.finalize_slot(&bank1);

        let all = store
            .get_signatures_for_address(&recipient, None, None, 10, CommitmentConfig::finalized())
            .unwrap();
        assert_eq!(
            all.iter().map(|entry| entry.signature).collect::<Vec<_>>(),
            vec![sig1, sig0]
        );

        let before = store
            .get_signatures_for_address(
                &recipient,
                Some(sig1),
                None,
                10,
                CommitmentConfig::finalized(),
            )
            .unwrap();
        assert_eq!(
            before
                .iter()
                .map(|entry| entry.signature)
                .collect::<Vec<_>>(),
            vec![sig0]
        );
    }

    #[test]
    fn test_get_signatures_for_address_matches_loaded_addresses() {
        let store = ErHistoryStore::default();
        let payer = Keypair::new();
        let loaded_address = Pubkey::new_unique();

        let bank = create_test_bank();
        let tx = VersionedTransaction::try_new(
            VersionedMessage::V0(v0::Message {
                header: MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 0,
                },
                recent_blockhash: bank.last_blockhash(),
                account_keys: vec![payer.pubkey()],
                instructions: vec![],
                address_table_lookups: vec![],
            }),
            &[&payer],
        )
        .unwrap();
        let signature = tx.signatures[0];

        store.record_transaction(
            &bank,
            VersionedTransactionWithStatusMeta {
                transaction: tx,
                meta: TransactionStatusMeta {
                    status: Ok(()),
                    fee: 5000,
                    pre_balances: vec![],
                    post_balances: vec![],
                    inner_instructions: None,
                    log_messages: None,
                    pre_token_balances: None,
                    post_token_balances: None,
                    rewards: Some(vec![]),
                    loaded_addresses: v0::LoadedAddresses {
                        writable: vec![loaded_address],
                        readonly: vec![],
                    },
                    return_data: None,
                    compute_units_consumed: Some(0),
                    cost_units: None,
                },
            },
        );
        store.finalize_slot(&bank);

        let matches = store
            .get_signatures_for_address(
                &loaded_address,
                None,
                None,
                10,
                CommitmentConfig::confirmed(),
            )
            .unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].signature, signature);
    }

    #[test]
    fn test_history_prunes_non_empty_slots_and_transactions_past_retention_limit() {
        let store = ErHistoryStore::new(3);
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let mut bank = Arc::new(create_test_bank());
        let mut signatures = Vec::new();

        for slot in 0..5u64 {
            if slot > 0 {
                bank = Arc::new(Bank::new_from_parent(bank, SlotLeader::new_unique(), slot));
            }

            let mut tx = create_test_tx(&bank, &payer, &recipient);
            tx.transaction.signatures[0] = Signature::from([slot as u8 + 1; 64]);
            signatures.push(tx.transaction.signatures[0]);
            assert_eq!(store.record_transaction(&bank, tx), Some(0));
            store.finalize_slot(&bank);
        }

        // Retention counts non-empty slots, so empty ER slots do not consume
        // the limit. Once the oldest non-empty slot falls out, its full
        // transaction metadata must fall out too.
        assert_eq!(store.get_first_available_block(), Some(2));
        assert_eq!(
            store.get_blocks(0, 10, CommitmentConfig::finalized()),
            vec![2, 3, 4]
        );
        assert!(
            store
                .get_transaction(&signatures[0], CommitmentConfig::confirmed())
                .is_none()
        );
        assert!(
            store
                .get_transaction(&signatures[1], CommitmentConfig::confirmed())
                .is_none()
        );
        assert!(
            store
                .get_transaction(&signatures[2], CommitmentConfig::confirmed())
                .is_some()
        );
    }

    #[test]
    fn replay_capture_is_immutable_commitment_aware_and_bounded() {
        let store = ErHistoryStore::new_with_replay_limit(3, 1);
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let bank = create_test_bank();
        let first = create_test_tx(&bank, &payer, &recipient);
        let first_signature = first.transaction.signatures[0];
        assert_eq!(store.record_transaction(&bank, first), Some(0));

        let account = AccountSharedData::new(10, 4, &Pubkey::new_unique());
        let first_capture = ErReplayCapture {
            reexecution_snapshot: None,
            accounts: vec![ErReplayAccountSnapshot {
                transaction_index: 0,
                key: payer.pubkey(),
                pre_account: account.clone(),
                post_account: account,
                touched: true,
            }],
            loaded_accounts_data_size: 4,
            transaction_fee: 5_000,
            prioritization_fee: 0,
        };
        let mut oversized = first_capture.clone();
        oversized.reexecution_snapshot = Some(vec![
            0;
            solana_runtime::bank::er_replay::MAX_ER_REPLAY_SNAPSHOT_BYTES
                + 1
        ]);
        assert!(!store.record_replay_capture(first_signature, oversized));
        assert!(store.record_replay_capture(first_signature, first_capture.clone()));
        assert!(store.record_replay_capture(first_signature, first_capture.clone()));
        let mut changed = first_capture.clone();
        changed.loaded_accounts_data_size = 1;
        assert!(!store.record_replay_capture(first_signature, changed));
        let mut changed = first_capture.clone();
        changed.reexecution_snapshot = Some(vec![1]);
        assert!(!store.record_replay_capture(first_signature, changed));
        assert_eq!(
            store.get_replay_capture(&first_signature, CommitmentConfig::confirmed()),
            Some(first_capture)
        );
        assert!(
            store
                .get_replay_capture(&first_signature, CommitmentConfig::finalized())
                .is_none()
        );
        store.finalize_slot(&bank);
        assert!(
            store
                .get_replay_capture(&first_signature, CommitmentConfig::finalized())
                .is_some()
        );

        let mut second = create_test_tx(&bank, &payer, &recipient);
        second.transaction.signatures[0] = Signature::from([2; 64]);
        let second_signature = second.transaction.signatures[0];
        assert_eq!(store.record_transaction(&bank, second), Some(1));
        let second_capture = ErReplayCapture {
            reexecution_snapshot: None,
            accounts: vec![],
            loaded_accounts_data_size: 0,
            transaction_fee: 5_000,
            prioritization_fee: 0,
        };
        assert!(store.record_replay_capture(second_signature, second_capture.clone()));
        assert!(
            store
                .get_replay_capture(&first_signature, CommitmentConfig::confirmed())
                .is_none()
        );
        assert_eq!(
            store.get_replay_capture(&second_signature, CommitmentConfig::confirmed()),
            Some(second_capture)
        );
    }

    #[test]
    fn test_empty_slots_do_not_consume_non_empty_slot_retention() {
        let store = ErHistoryStore::new(3);
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();

        let bank0 = Arc::new(create_test_bank());
        let tx = create_test_tx(&bank0, &payer, &recipient);
        let signature = tx.transaction.signatures[0];
        store.record_transaction(&bank0, tx);
        store.finalize_slot(&bank0);

        let mut bank = bank0;
        for slot in 1u64..5 {
            bank = Arc::new(Bank::new_from_parent(bank, SlotLeader::new_unique(), slot));
            store.finalize_slot(&bank);
        }

        assert_eq!(store.get_first_available_block(), Some(0));
        assert_eq!(
            store.get_blocks(0, 10, CommitmentConfig::finalized()),
            vec![0]
        );
        assert!(
            store
                .get_transaction(&signature, CommitmentConfig::confirmed())
                .is_some()
        );
    }
}
