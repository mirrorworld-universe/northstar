use {
    crate::{checkpoint::CheckpointCommitmentV1, ErStateDiff, ErStateDiffAccount},
    log::warn,
    northstar_portal::{
        find_checkpoint_cursor_pda, find_checkpoint_pda, find_delegation_record_pda,
        find_fee_vault_pda, find_token_withdrawal_authorization_pda, AccumulateTokenWithdrawal,
        BeginSettlement, CommitCheckpoint, FinishSettlement, PortalInstruction, ProposeCheckpoint,
        SettleAccountLamports, SettleAccountOwner, SettleDepositReceipt, WriteSettlementChunk,
        MAX_SETTLEMENT_CHUNK, MAX_SETTLEMENT_LAMPORT_ACCOUNTS,
    },
    solana_account::ReadableAccount,
    solana_clock::Slot,
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_packet::PACKET_DATA_SIZE,
    solana_pubkey::Pubkey,
    solana_sdk_ids::system_program,
    solana_sha256_hasher::hashv,
    solana_signer::Signer,
    solana_transaction::Transaction,
    std::collections::{HashMap, HashSet},
};

const SETTLEMENT_CHECKSUM_DOMAIN: &[u8] = b"northstar-settlement-v0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementChunk {
    pub account: Pubkey,
    pub account_data_offset: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptBalanceSettlement {
    pub receipt: Pubkey,
    pub er_source: Pubkey,
    pub l1_recipient: Pubkey,
    pub balance: u64,
    /// Cumulative lamports withdrawn from this ER source's DepositReceipt.
    pub withdrawn: u64,
    /// Lamports paid to `l1_recipient` by this settlement item.
    pub payout_lamports: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawalPayoutEvent {
    pub er_source: Pubkey,
    pub l1_recipient: Pubkey,
    pub lamports: u64,
    /// Cumulative withdrawal amount for this ER source after this event.
    pub cumulative_withdrawn: u64,
    pub signature: solana_signature::Signature,
    pub er_slot: Slot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenWithdrawalPayoutEvent {
    pub bridge_program: Pubkey,
    pub session_bridge: Pubkey,
    pub er_token_account: Pubkey,
    pub l1_destination_token_account: Pubkey,
    pub amount: u64,
    pub decimals: u8,
    pub signature: solana_signature::Signature,
    pub er_slot: Slot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenWithdrawalSettlement {
    pub bridge_program: Pubkey,
    pub session_bridge: Pubkey,
    pub er_token_account: Pubkey,
    pub vault: Pubkey,
    pub vault_token_account: Pubkey,
    pub l1_destination_token_account: Pubkey,
    pub mint: Pubkey,
    pub token_program: Pubkey,
    pub amount: u64,
    pub withdrawn: u64,
    pub decimals: u8,
}

impl TokenWithdrawalSettlement {
    pub(crate) fn payout(&self) -> northstar_portal::payout_wire::Payout<'_> {
        northstar_portal::payout_wire::Payout {
            bridge_program: self.bridge_program.as_array(),
            session_bridge: self.session_bridge.as_array(),
            er_token_account: self.er_token_account.as_array(),
            vault: self.vault.as_array(),
            vault_token_account: self.vault_token_account.as_array(),
            destination_token_account: self.l1_destination_token_account.as_array(),
            mint: self.mint.as_array(),
            token_program: self.token_program.as_array(),
            amount: self.amount,
            withdrawn: self.withdrawn,
            decimals: self.decimals,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountOwnerSettlement {
    pub account: Pubkey,
    pub owner: Pubkey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountLamportsSettlement {
    pub account: Pubkey,
    pub lamports: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettlementUnsupportedChange {
    MissingL1Account {
        account: Pubkey,
    },
    DataLengthChanged {
        account: Pubkey,
        l1_len: usize,
        er_len: usize,
    },
    LamportsChanged {
        account: Pubkey,
        l1_lamports: u64,
        er_lamports: u64,
    },
    OwnerChanged {
        account: Pubkey,
        l1_owner: Pubkey,
        er_owner: Pubkey,
    },
    ExecutableChanged {
        account: Pubkey,
        l1_executable: bool,
        er_executable: bool,
    },
    RentEpochChanged {
        account: Pubkey,
        l1_rent_epoch: u64,
        er_rent_epoch: u64,
    },
    TooManyLamportChanges {
        count: usize,
        max: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementPlan {
    pub er_slot: Slot,
    pub checksum: [u8; 32],
    pub chunks: Vec<SettlementChunk>,
    pub owner_changes: Vec<AccountOwnerSettlement>,
    pub lamport_changes: Vec<AccountLamportsSettlement>,
    pub receipt_balances: Vec<ReceiptBalanceSettlement>,
    pub token_withdrawals: Vec<TokenWithdrawalSettlement>,
    pub unsupported_changes: Vec<SettlementUnsupportedChange>,
}

impl SettlementPlan {
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
            && self.owner_changes.is_empty()
            && self.lamport_changes.is_empty()
            && self.receipt_balances.is_empty()
            && self.token_withdrawals.is_empty()
    }

    pub fn has_unsupported_changes(&self) -> bool {
        !self.unsupported_changes.is_empty()
    }

    pub fn recomputed_checksum(&self) -> [u8; 32] {
        checksum_settlement(
            self.er_slot,
            &self.chunks,
            &self.owner_changes,
            &self.lamport_changes,
            &self.receipt_balances,
            &self.token_withdrawals,
        )
    }

    pub fn checkpoint_proposal_transaction(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: &Keypair,
        recent_blockhash: Hash,
        challenge_window_slots: u64,
        commitment: &CheckpointCommitmentV1,
    ) -> Option<Transaction> {
        (!self.has_unsupported_changes()
            && commitment.session == session_pda
            && commitment.er_slot == self.er_slot)
            .then(|| {
                sign_settlement_transaction(
                    &[self.checkpoint_proposal_instruction(
                        portal_program_id,
                        session_pda,
                        validator.pubkey(),
                        challenge_window_slots,
                        commitment,
                    )],
                    validator,
                    recent_blockhash,
                )
            })
    }

    pub fn checkpoint_commit_transaction(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: &Keypair,
        recent_blockhash: Hash,
    ) -> Transaction {
        sign_settlement_transaction(
            &[self.checkpoint_commit_instruction(
                portal_program_id,
                session_pda,
                validator.pubkey(),
            )],
            validator,
            recent_blockhash,
        )
    }

    pub fn portal_transactions(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: &Keypair,
        recent_blockhash: Hash,
    ) -> Vec<Transaction> {
        if self.is_empty() {
            return vec![];
        }
        self.portal_transactions_inner(
            portal_program_id,
            session_pda,
            validator,
            recent_blockhash,
            self.checksum,
            true,
        )
    }

    pub fn portal_retry_transactions_after_begin(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: &Keypair,
        recent_blockhash: Hash,
    ) -> Vec<Transaction> {
        if self.is_empty() {
            return vec![];
        }
        self.portal_transactions_inner(
            portal_program_id,
            session_pda,
            validator,
            recent_blockhash,
            self.checksum,
            false,
        )
    }

    pub(crate) fn portal_transactions_with_effect_commitment(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: &Keypair,
        recent_blockhash: Hash,
        effect_commitment: [u8; 32],
        resume_accumulator: Option<[u8; 32]>,
    ) -> Vec<Transaction> {
        let skip_lamports = resume_accumulator
            .is_some_and(|accumulator| self.lamports_already_applied(accumulator));
        self.portal_instruction_batches_inner(
            portal_program_id,
            session_pda,
            validator,
            resume_accumulator.is_none(),
            effect_commitment,
        )
        .into_iter()
        .filter_map(|mut instructions| {
            if skip_lamports {
                instructions.retain(|instruction| instruction.data.first() != Some(&12));
            }
            (!instructions.is_empty())
                .then(|| sign_settlement_transaction(&instructions, validator, recent_blockhash))
        })
        .collect()
    }

    fn lamport_accumulator_before(&self) -> [u8; 32] {
        checksum_settlement(
            self.er_slot,
            &self.chunks,
            &self.owner_changes,
            &[],
            &[],
            &[],
        )
    }

    fn lamports_already_applied(&self, accumulator: [u8; 32]) -> bool {
        if self.lamport_changes.is_empty() {
            return false;
        }
        let mut checksum = self.lamport_accumulator_before();
        for change in &self.lamport_changes {
            checksum = accumulate_lamports_checksum(checksum, &change.account, change.lamports);
        }
        if checksum == accumulator {
            return true;
        }
        for receipt in &self.receipt_balances {
            checksum = accumulate_receipt_checksum(
                checksum,
                &receipt.er_source,
                &receipt.l1_recipient,
                receipt.balance,
                receipt.withdrawn,
                receipt.payout_lamports,
            );
            if checksum == accumulator {
                return true;
            }
        }
        for withdrawal in &self.token_withdrawals {
            checksum = accumulate_token_withdrawal_checksum(checksum, withdrawal);
            if checksum == accumulator {
                return true;
            }
        }
        false
    }

    fn portal_transactions_inner(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: &Keypair,
        recent_blockhash: Hash,
        effect_commitment: [u8; 32],
        include_begin: bool,
    ) -> Vec<Transaction> {
        self.portal_instruction_batches_inner(
            portal_program_id,
            session_pda,
            validator,
            include_begin,
            effect_commitment,
        )
        .into_iter()
        .map(|instructions| sign_settlement_transaction(&instructions, validator, recent_blockhash))
        .collect()
    }

    pub fn portal_instruction_batches(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: &Keypair,
        include_begin: bool,
    ) -> Vec<Vec<Instruction>> {
        if self.is_empty() {
            return vec![];
        }
        self.portal_instruction_batches_inner(
            portal_program_id,
            session_pda,
            validator,
            include_begin,
            self.checksum,
        )
    }

    fn portal_instruction_batches_inner(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: &Keypair,
        include_begin: bool,
        effect_commitment: [u8; 32],
    ) -> Vec<Vec<Instruction>> {
        let mut instructions = self.portal_instructions_inner(
            portal_program_id,
            session_pda,
            validator.pubkey(),
            include_begin,
            effect_commitment,
        );
        if self.token_withdrawals.is_empty() {
            return split_settlement_instruction_batches(instructions, validator);
        }
        let finish = instructions.pop();
        let had_effects = !instructions.is_empty();
        let mut batches = split_settlement_instruction_batches(instructions, validator);
        if had_effects && batches.is_empty() {
            return vec![];
        }
        if let Some(finish) = finish {
            batches.push(vec![finish]);
        }
        batches
    }

    pub fn portal_instructions(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: Pubkey,
    ) -> Vec<Instruction> {
        if self.is_empty() {
            return vec![];
        }
        self.portal_instructions_inner(
            portal_program_id,
            session_pda,
            validator,
            true,
            self.checksum,
        )
    }

    pub fn checkpoint_proposal_instruction(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: Pubkey,
        challenge_window_slots: u64,
        commitment: &CheckpointCommitmentV1,
    ) -> Instruction {
        let (checkpoint, _) = find_checkpoint_pda(&portal_program_id, &session_pda, self.er_slot);
        let (cursor, _) = find_checkpoint_cursor_pda(&portal_program_id, &session_pda);
        Instruction {
            program_id: portal_program_id,
            accounts: vec![
                AccountMeta::new(validator, true),
                AccountMeta::new_readonly(session_pda, false),
                AccountMeta::new(checkpoint, false),
                AccountMeta::new(cursor, false),
                AccountMeta::new_readonly(system_program::id(), false),
            ],
            data: borsh::to_vec(&PortalInstruction::ProposeCheckpoint(ProposeCheckpoint {
                er_slot: self.er_slot,
                step_count: u64::from(commitment.step_count),
                previous_state_root: commitment.previous_state_root,
                new_state_root: commitment.new_state_root,
                trace_root: commitment.trace_root,
                tx_effect_root: commitment.transaction_effect_root,
                readonly_l1_root: commitment.readonly_l1_root,
                da_commitment: commitment.da_commitment,
                effect_commitment: commitment.effect_commitment,
                challenge_window_slots,
            }))
            .unwrap(),
        }
    }

    pub fn checkpoint_commit_instruction(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: Pubkey,
    ) -> Instruction {
        let (checkpoint, _) = find_checkpoint_pda(&portal_program_id, &session_pda, self.er_slot);
        let (cursor, _) = find_checkpoint_cursor_pda(&portal_program_id, &session_pda);
        Instruction {
            program_id: portal_program_id,
            accounts: vec![
                AccountMeta::new_readonly(validator, true),
                AccountMeta::new_readonly(session_pda, false),
                AccountMeta::new(checkpoint, false),
                AccountMeta::new(cursor, false),
                AccountMeta::new(validator, false),
            ],
            data: borsh::to_vec(&PortalInstruction::CommitCheckpoint(CommitCheckpoint {
                er_slot: self.er_slot,
            }))
            .unwrap(),
        }
    }

    fn portal_instructions_inner(
        &self,
        portal_program_id: Pubkey,
        session_pda: Pubkey,
        validator: Pubkey,
        include_begin: bool,
        effect_commitment: [u8; 32],
    ) -> Vec<Instruction> {
        if self.has_unsupported_changes() {
            warn!(
                "Portal settlement skipping unsupported account changes: {:?}",
                self.unsupported_changes
            );
        }
        // A bound zero-effect checkpoint still needs Begin/Finish to release admission.
        if self.is_empty() && self.has_unsupported_changes() {
            return vec![];
        }

        let (checkpoint, _) = find_checkpoint_pda(&portal_program_id, &session_pda, self.er_slot);
        let (checkpoint_cursor, _) = find_checkpoint_cursor_pda(&portal_program_id, &session_pda);
        let mut instructions = Vec::with_capacity(
            self.chunks.len()
                + self.owner_changes.len()
                + usize::from(!self.lamport_changes.is_empty())
                + self.receipt_balances.len()
                + 2,
        );
        if include_begin {
            instructions.push(Instruction {
                program_id: portal_program_id,
                accounts: vec![
                    AccountMeta::new_readonly(validator, true),
                    AccountMeta::new(session_pda, false),
                    AccountMeta::new_readonly(checkpoint, false),
                ],
                data: borsh::to_vec(&PortalInstruction::BeginSettlement(BeginSettlement {
                    er_slot: self.er_slot,
                    checksum: self.checksum,
                    effect_commitment,
                }))
                .unwrap(),
            });
        }

        for chunk in &self.chunks {
            let mut chunk_data = [0; MAX_SETTLEMENT_CHUNK];
            chunk_data[..chunk.data.len()].copy_from_slice(&chunk.data);
            let (delegation_record, _) =
                find_delegation_record_pda(&portal_program_id, &chunk.account);
            instructions.push(Instruction {
                program_id: portal_program_id,
                accounts: vec![
                    AccountMeta::new_readonly(validator, true),
                    AccountMeta::new(session_pda, false),
                    AccountMeta::new(chunk.account, false),
                    AccountMeta::new_readonly(delegation_record, false),
                ],
                data: borsh::to_vec(&PortalInstruction::WriteSettlementChunk(
                    WriteSettlementChunk {
                        er_slot: self.er_slot,
                        checksum: self.checksum,
                        account_data_offset: chunk.account_data_offset,
                        chunk_len: chunk.data.len() as u16,
                        chunk: chunk_data,
                    },
                ))
                .unwrap(),
            });
        }

        for owner_change in &self.owner_changes {
            let (delegation_record, _) =
                find_delegation_record_pda(&portal_program_id, &owner_change.account);
            instructions.push(Instruction {
                program_id: portal_program_id,
                accounts: vec![
                    AccountMeta::new_readonly(validator, true),
                    AccountMeta::new(session_pda, false),
                    AccountMeta::new(owner_change.account, false),
                    AccountMeta::new(delegation_record, false),
                ],
                data: borsh::to_vec(&PortalInstruction::SettleAccountOwner(SettleAccountOwner {
                    er_slot: self.er_slot,
                    checksum: self.checksum,
                    owner: owner_change.owner,
                }))
                .unwrap(),
            });
        }

        if !self.lamport_changes.is_empty() {
            let mut lamports = [0; MAX_SETTLEMENT_LAMPORT_ACCOUNTS];
            let mut accounts = vec![
                AccountMeta::new_readonly(validator, true),
                AccountMeta::new(session_pda, false),
            ];
            for (index, lamport_change) in self.lamport_changes.iter().enumerate() {
                lamports[index] = lamport_change.lamports;
                let (delegation_record, _) =
                    find_delegation_record_pda(&portal_program_id, &lamport_change.account);
                accounts.push(AccountMeta::new(lamport_change.account, false));
                accounts.push(AccountMeta::new_readonly(delegation_record, false));
            }
            accounts.push(AccountMeta::new(
                find_fee_vault_pda(&portal_program_id).0,
                false,
            ));
            let mut data = borsh::to_vec(&PortalInstruction::SettleAccountLamports(
                SettleAccountLamports {
                    er_slot: self.er_slot,
                    checksum: self.checksum,
                    account_count: self.lamport_changes.len() as u8,
                    lamports,
                },
            ))
            .unwrap();
            data.extend_from_slice(&self.lamport_accumulator_before());
            instructions.push(Instruction {
                program_id: portal_program_id,
                accounts,
                data,
            });
        }

        for receipt in &self.receipt_balances {
            let deposit_receipt = receipt.receipt;
            instructions.push(Instruction {
                program_id: portal_program_id,
                accounts: vec![
                    AccountMeta::new_readonly(validator, true),
                    AccountMeta::new(session_pda, false),
                    AccountMeta::new(deposit_receipt, false),
                    AccountMeta::new_readonly(receipt.er_source, false),
                    AccountMeta::new(receipt.l1_recipient, false),
                ],
                data: borsh::to_vec(&PortalInstruction::SettleDepositReceipt(
                    SettleDepositReceipt {
                        er_slot: self.er_slot,
                        checksum: self.checksum,
                        balance: receipt.balance,
                        withdrawn: receipt.withdrawn,
                        payout_lamports: receipt.payout_lamports,
                        l1_recipient: receipt.l1_recipient,
                    },
                ))
                .unwrap(),
            });
        }

        instructions.push(Instruction {
            program_id: portal_program_id,
            accounts: vec![
                AccountMeta::new_readonly(validator, true),
                AccountMeta::new(session_pda, false),
                AccountMeta::new(checkpoint, false),
                AccountMeta::new(checkpoint_cursor, false),
            ],
            data: borsh::to_vec(&PortalInstruction::FinishSettlement(FinishSettlement {
                er_slot: self.er_slot,
                checksum: self.checksum,
            }))
            .unwrap(),
        });
        instructions
    }
}

pub fn token_withdrawal_authorization_transactions(
    withdrawals: &[TokenWithdrawalSettlement],
    portal_program_id: Pubkey,
    session_pda: Pubkey,
    er_slot: Slot,
    checksum: [u8; 32],
    validator: &Keypair,
    recent_blockhash: Hash,
) -> Vec<Transaction> {
    let checkpoint = find_checkpoint_pda(&portal_program_id, &session_pda, er_slot).0;
    withdrawals
        .iter()
        .map(|withdrawal| {
            let authorization = find_token_withdrawal_authorization_pda(
                &portal_program_id,
                &checkpoint,
                &withdrawal.vault,
                withdrawal.withdrawn,
            )
            .0;
            let instruction = Instruction {
                program_id: portal_program_id,
                accounts: vec![
                    AccountMeta::new(validator.pubkey(), true),
                    AccountMeta::new(session_pda, false),
                    AccountMeta::new_readonly(withdrawal.session_bridge, false),
                    AccountMeta::new_readonly(withdrawal.vault, false),
                    AccountMeta::new_readonly(withdrawal.er_token_account, false),
                    AccountMeta::new_readonly(withdrawal.vault_token_account, false),
                    AccountMeta::new_readonly(withdrawal.l1_destination_token_account, false),
                    AccountMeta::new_readonly(withdrawal.mint, false),
                    AccountMeta::new_readonly(withdrawal.token_program, false),
                    AccountMeta::new(authorization, false),
                    AccountMeta::new_readonly(system_program::id(), false),
                ],
                data: borsh::to_vec(&PortalInstruction::AccumulateTokenWithdrawal(
                    AccumulateTokenWithdrawal {
                        er_slot,
                        checksum,
                        amount: withdrawal.amount,
                        withdrawn: withdrawal.withdrawn,
                        decimals: withdrawal.decimals,
                    },
                ))
                .unwrap(),
            };
            sign_settlement_transaction(&[instruction], validator, recent_blockhash)
        })
        .collect()
}

pub fn token_withdrawal_transactions(
    withdrawals: &[TokenWithdrawalSettlement],
    portal_program_id: Pubkey,
    session_pda: Pubkey,
    er_slot: Slot,
    effect_commitment: [u8; 32],
    validator: &Keypair,
    recent_blockhash: Hash,
) -> Vec<Transaction> {
    let checkpoint = find_checkpoint_pda(&portal_program_id, &session_pda, er_slot).0;
    withdrawals
        .iter()
        .map(|withdrawal| {
            let instruction = Instruction {
                program_id: withdrawal.bridge_program,
                accounts: vec![
                    AccountMeta::new_readonly(validator.pubkey(), true),
                    AccountMeta::new(session_pda, false),
                    AccountMeta::new_readonly(checkpoint, false),
                    AccountMeta::new(
                        find_token_withdrawal_authorization_pda(
                            &portal_program_id,
                            &checkpoint,
                            &withdrawal.vault,
                            withdrawal.withdrawn,
                        )
                        .0,
                        false,
                    ),
                    AccountMeta::new_readonly(withdrawal.session_bridge, false),
                    AccountMeta::new_readonly(portal_program_id, false),
                    AccountMeta::new(withdrawal.vault, false),
                    AccountMeta::new_readonly(withdrawal.er_token_account, false),
                    AccountMeta::new(withdrawal.vault_token_account, false),
                    AccountMeta::new(withdrawal.l1_destination_token_account, false),
                    AccountMeta::new_readonly(withdrawal.mint, false),
                    AccountMeta::new_readonly(withdrawal.token_program, false),
                ],
                data: borsh::to_vec(
                    &northstar_token_bridge::instruction::TokenBridgeInstruction::SettleWithdrawal {
                        er_slot,
                        checksum: effect_commitment,
                        amount: withdrawal.amount,
                        withdrawn: withdrawal.withdrawn,
                        decimals: withdrawal.decimals,
                    },
                )
                .unwrap(),
            };
            sign_settlement_transaction(&[instruction], validator, recent_blockhash)
        })
        .collect()
}

fn sign_settlement_transaction(
    instructions: &[Instruction],
    validator: &Keypair,
    recent_blockhash: Hash,
) -> Transaction {
    Transaction::new_signed_with_payer(
        instructions,
        Some(&validator.pubkey()),
        &[validator],
        recent_blockhash,
    )
}

fn settlement_transaction_size(instructions: &[Instruction], validator: &Keypair) -> usize {
    let transaction = sign_settlement_transaction(instructions, validator, Hash::default());
    bincode::serialized_size(&transaction).unwrap_or(u64::MAX) as usize
}

fn split_settlement_instruction_batches(
    instructions: Vec<Instruction>,
    validator: &Keypair,
) -> Vec<Vec<Instruction>> {
    let mut batches = vec![];
    let mut current = vec![];

    for instruction in instructions {
        let single_instruction_size =
            settlement_transaction_size(std::slice::from_ref(&instruction), validator);
        if single_instruction_size > PACKET_DATA_SIZE {
            warn!(
                "Portal settlement instruction exceeds packet size: instruction_size={} \
                 packet_size={}",
                single_instruction_size, PACKET_DATA_SIZE
            );
            return vec![];
        }

        current.push(instruction);
        if settlement_transaction_size(&current, validator) <= PACKET_DATA_SIZE {
            continue;
        }

        let next = current
            .pop()
            .expect("current batch contains just-pushed instruction");
        if !current.is_empty() {
            batches.push(current);
        }
        current = vec![next];
    }

    if !current.is_empty() {
        batches.push(current);
    }

    batches
}

pub fn build_settlement_plan(
    diff: &ErStateDiff,
    delegated_accounts: &HashSet<Pubkey>,
    er_slot: Slot,
    receipt_balances: Vec<ReceiptBalanceSettlement>,
) -> Option<SettlementPlan> {
    build_plan(diff, delegated_accounts, er_slot, receipt_balances, false)
}

pub(crate) fn build_continuity_settlement_plan(
    diff: &ErStateDiff,
    delegated_accounts: &HashSet<Pubkey>,
    er_slot: Slot,
    receipt_balances: Vec<ReceiptBalanceSettlement>,
) -> Option<SettlementPlan> {
    build_plan(diff, delegated_accounts, er_slot, receipt_balances, true)
}

fn build_plan(
    diff: &ErStateDiff,
    delegated_accounts: &HashSet<Pubkey>,
    er_slot: Slot,
    receipt_balances: Vec<ReceiptBalanceSettlement>,
    coalesce: bool,
) -> Option<SettlementPlan> {
    let mut chunks = vec![];
    let mut owner_changes = vec![];
    let mut lamport_candidates = vec![];
    let mut unsupported_changes = vec![];
    let mut unsupported_accounts = HashSet::new();
    let mut receipt_payouts_by_recipient = HashMap::<Pubkey, u128>::new();
    for receipt in &receipt_balances {
        *receipt_payouts_by_recipient
            .entry(receipt.l1_recipient)
            .or_default() += receipt.payout_lamports as u128;
    }

    for account_diff in &diff.accounts {
        if !delegated_accounts.contains(&account_diff.pubkey) {
            continue;
        }

        let account_unsupported_changes = unsupported_changes_for_account(account_diff);
        if !account_unsupported_changes.is_empty() {
            unsupported_accounts.extend(
                account_unsupported_changes
                    .iter()
                    .filter_map(SettlementUnsupportedChange::account),
            );
            unsupported_changes.extend(account_unsupported_changes);
            continue;
        }

        let Some(l1_account) = account_diff.l1_account.as_ref() else {
            continue;
        };
        let er_account = &account_diff.er_account;

        if l1_account.owner() != er_account.owner() {
            owner_changes.push(AccountOwnerSettlement {
                account: account_diff.pubkey,
                owner: *er_account.owner(),
            });
        }
        let l1_lamports = l1_account.lamports();
        let er_lamports = er_account.lamports();
        let receipt_payout = receipt_payouts_by_recipient
            .get(&account_diff.pubkey)
            .copied()
            .unwrap_or(0);
        let post_receipt_l1_lamports = (l1_lamports as u128).saturating_add(receipt_payout);
        if post_receipt_l1_lamports != er_lamports as u128 {
            if let Some(target_before_payout) = (er_lamports as u128)
                .checked_sub(receipt_payout)
                .and_then(|target| u64::try_from(target).ok())
            {
                lamport_candidates.push((
                    account_diff.pubkey,
                    l1_lamports,
                    er_lamports,
                    target_before_payout,
                ));
            } else {
                unsupported_accounts.insert(account_diff.pubkey);
                unsupported_changes.push(SettlementUnsupportedChange::LamportsChanged {
                    account: account_diff.pubkey,
                    l1_lamports,
                    er_lamports,
                });
            }
        }
        chunks.extend(data_chunks_for_account(
            account_diff.pubkey,
            l1_account.data(),
            er_account.data(),
            coalesce,
        ));
    }

    let mut lamport_changes = vec![];
    if lamport_candidates.len() > MAX_SETTLEMENT_LAMPORT_ACCOUNTS {
        unsupported_changes.push(SettlementUnsupportedChange::TooManyLamportChanges {
            count: lamport_candidates.len(),
            max: MAX_SETTLEMENT_LAMPORT_ACCOUNTS,
        });
        unsupported_accounts.extend(lamport_candidates.iter().map(|(account, _, _, _)| *account));
    } else if !lamport_candidates.is_empty() {
        let l1_total = lamport_candidates
            .iter()
            .map(|(_, l1_lamports, _, _)| *l1_lamports as u128)
            .sum::<u128>();
        let target_total = lamport_candidates
            .iter()
            .map(|(_, _, _, target_lamports)| *target_lamports as u128)
            .sum::<u128>();
        if l1_total < target_total {
            unsupported_accounts
                .extend(lamport_candidates.iter().map(|(account, _, _, _)| *account));
            unsupported_changes.extend(lamport_candidates.iter().map(
                |(account, l1_lamports, er_lamports, _)| {
                    SettlementUnsupportedChange::LamportsChanged {
                        account: *account,
                        l1_lamports: *l1_lamports,
                        er_lamports: *er_lamports,
                    }
                },
            ));
        } else {
            lamport_changes.extend(lamport_candidates.into_iter().map(
                |(account, _, _, target_lamports)| AccountLamportsSettlement {
                    account,
                    lamports: target_lamports,
                },
            ));
        }
    }

    if !unsupported_changes.is_empty() {
        chunks.retain(|chunk| !unsupported_accounts.contains(&chunk.account));
        owner_changes.retain(|owner_change| !unsupported_accounts.contains(&owner_change.account));
        lamport_changes
            .retain(|lamport_change| !unsupported_accounts.contains(&lamport_change.account));
        warn!("Portal settlement skipping unsupported account changes: {unsupported_changes:?}",);
    }

    if chunks.is_empty()
        && owner_changes.is_empty()
        && lamport_changes.is_empty()
        && receipt_balances.is_empty()
        && unsupported_changes.is_empty()
    {
        return None;
    }

    Some(SettlementPlan {
        er_slot,
        checksum: checksum_settlement(
            er_slot,
            &chunks,
            &owner_changes,
            &lamport_changes,
            &receipt_balances,
            &[],
        ),
        chunks,
        owner_changes,
        lamport_changes,
        receipt_balances,
        token_withdrawals: vec![],
        unsupported_changes,
    })
}

fn unsupported_changes_for_account(
    account_diff: &ErStateDiffAccount,
) -> Vec<SettlementUnsupportedChange> {
    let mut unsupported_changes = vec![];
    let Some(l1_account) = account_diff.l1_account.as_ref() else {
        unsupported_changes.push(SettlementUnsupportedChange::MissingL1Account {
            account: account_diff.pubkey,
        });
        return unsupported_changes;
    };
    let er_account = &account_diff.er_account;

    if l1_account.data().len() != er_account.data().len() {
        unsupported_changes.push(SettlementUnsupportedChange::DataLengthChanged {
            account: account_diff.pubkey,
            l1_len: l1_account.data().len(),
            er_len: er_account.data().len(),
        });
    }
    if l1_account.executable() != er_account.executable() {
        unsupported_changes.push(SettlementUnsupportedChange::ExecutableChanged {
            account: account_diff.pubkey,
            l1_executable: l1_account.executable(),
            er_executable: er_account.executable(),
        });
    }
    if l1_account.rent_epoch() != er_account.rent_epoch() {
        unsupported_changes.push(SettlementUnsupportedChange::RentEpochChanged {
            account: account_diff.pubkey,
            l1_rent_epoch: l1_account.rent_epoch(),
            er_rent_epoch: er_account.rent_epoch(),
        });
    }

    unsupported_changes
}

impl SettlementUnsupportedChange {
    fn account(&self) -> Option<Pubkey> {
        match self {
            Self::MissingL1Account { account }
            | Self::DataLengthChanged { account, .. }
            | Self::OwnerChanged { account, .. }
            | Self::ExecutableChanged { account, .. }
            | Self::RentEpochChanged { account, .. }
            | Self::LamportsChanged { account, .. } => Some(*account),
            Self::TooManyLamportChanges { .. } => None,
        }
    }
}

fn data_chunks_for_account(
    pubkey: Pubkey,
    l1_data: &[u8],
    er_data: &[u8],
    coalesce: bool,
) -> Vec<SettlementChunk> {
    debug_assert_eq!(l1_data.len(), er_data.len());

    let mut changed = l1_data
        .iter()
        .zip(er_data)
        .enumerate()
        .filter_map(|(offset, (before, after))| (before != after).then_some(offset))
        .peekable();
    let mut chunks = vec![];
    while let Some(start) = changed.next() {
        let mut end = start;
        // Portal writes have a fixed-size wire payload even for short chunks.
        while let Some(offset) = changed.next_if(|&offset| {
            offset - start < MAX_SETTLEMENT_CHUNK && (coalesce || offset == end + 1)
        }) {
            end = offset;
        }
        chunks.push(SettlementChunk {
            account: pubkey,
            account_data_offset: start as u32,
            data: er_data[start..=end].to_vec(),
        });
    }
    chunks
}

fn checksum_settlement(
    er_slot: Slot,
    chunks: &[SettlementChunk],
    owner_changes: &[AccountOwnerSettlement],
    lamport_changes: &[AccountLamportsSettlement],
    receipt_balances: &[ReceiptBalanceSettlement],
    token_withdrawals: &[TokenWithdrawalSettlement],
) -> [u8; 32] {
    let mut checksum = initial_settlement_checksum(er_slot);
    for chunk in chunks {
        checksum = accumulate_data_chunk_checksum(
            checksum,
            &chunk.account,
            chunk.account_data_offset,
            &chunk.data,
        );
    }
    for owner_change in owner_changes {
        checksum = accumulate_owner_checksum(checksum, &owner_change.account, &owner_change.owner);
    }
    for lamport_change in lamport_changes {
        checksum = accumulate_lamports_checksum(
            checksum,
            &lamport_change.account,
            lamport_change.lamports,
        );
    }
    for receipt in receipt_balances {
        checksum = accumulate_receipt_checksum(
            checksum,
            &receipt.er_source,
            &receipt.l1_recipient,
            receipt.balance,
            receipt.withdrawn,
            receipt.payout_lamports,
        );
    }
    for withdrawal in token_withdrawals {
        checksum = accumulate_token_withdrawal_checksum(checksum, withdrawal);
    }
    checksum
}

// Sonic: Must stay byte-identical to programs/portal/src/instructions/settlement.rs helpers.
fn initial_settlement_checksum(er_slot: Slot) -> [u8; 32] {
    hashv(&[SETTLEMENT_CHECKSUM_DOMAIN, &er_slot.to_le_bytes()]).to_bytes()
}

fn accumulate_data_chunk_checksum(
    accumulator: [u8; 32],
    account: &Pubkey,
    account_data_offset: u32,
    data: &[u8],
) -> [u8; 32] {
    hashv(&[
        &accumulator,
        b"data",
        account.as_ref(),
        &account_data_offset.to_le_bytes(),
        &(data.len() as u32).to_le_bytes(),
        data,
    ])
    .to_bytes()
}

fn accumulate_owner_checksum(accumulator: [u8; 32], account: &Pubkey, owner: &Pubkey) -> [u8; 32] {
    hashv(&[&accumulator, b"owner", account.as_ref(), owner.as_ref()]).to_bytes()
}

fn accumulate_lamports_checksum(
    accumulator: [u8; 32],
    account: &Pubkey,
    lamports: u64,
) -> [u8; 32] {
    hashv(&[
        &accumulator,
        b"lamports",
        account.as_ref(),
        &lamports.to_le_bytes(),
    ])
    .to_bytes()
}

fn accumulate_receipt_checksum(
    accumulator: [u8; 32],
    er_source: &Pubkey,
    l1_recipient: &Pubkey,
    balance: u64,
    withdrawn: u64,
    payout_lamports: u64,
) -> [u8; 32] {
    hashv(&[
        &accumulator,
        b"receipt",
        er_source.as_ref(),
        l1_recipient.as_ref(),
        &balance.to_le_bytes(),
        &withdrawn.to_le_bytes(),
        &payout_lamports.to_le_bytes(),
    ])
    .to_bytes()
}

fn accumulate_token_withdrawal_checksum(
    accumulator: [u8; 32],
    withdrawal: &TokenWithdrawalSettlement,
) -> [u8; 32] {
    withdrawal.payout().accumulate(&accumulator)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_account::{AccountSharedData, WritableAccount},
        solana_lattice_hash::lt_hash::LtHash,
        std::collections::HashSet,
    };

    fn account(data: &[u8], lamports: u64, owner: &Pubkey) -> AccountSharedData {
        let mut account = AccountSharedData::new(lamports, data.len(), owner);
        account.data_as_mut_slice().copy_from_slice(data);
        account
    }

    fn diff_for_account(
        pubkey: Pubkey,
        l1_account: Option<AccountSharedData>,
        er_account: AccountSharedData,
    ) -> ErStateDiff {
        ErStateDiff {
            accounts: vec![ErStateDiffAccount {
                pubkey,
                l1_account,
                er_account,
                l1_lt_hash: LtHash::identity(),
                er_lt_hash: LtHash::identity(),
            }],
            lt_hash: LtHash::identity(),
        }
    }

    #[test]
    fn unchanged_data_produces_no_chunks() {
        let pubkey = Pubkey::new_unique();
        for coalesce in [false, true] {
            assert!(data_chunks_for_account(pubkey, &[1, 2, 3], &[1, 2, 3], coalesce).is_empty());
        }
    }

    #[test]
    fn chunks_only_changed_ranges() {
        let pubkey = Pubkey::new_unique();
        let chunks = data_chunks_for_account(pubkey, &[0, 0, 0, 0, 0], &[0, 7, 8, 0, 9], false);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].account, pubkey);
        assert_eq!(chunks[0].account_data_offset, 1);
        assert_eq!(chunks[0].data, vec![7, 8]);
        assert_eq!(chunks[1].account_data_offset, 4);
        assert_eq!(chunks[1].data, vec![9]);
    }

    #[test]
    fn callback_projection_uses_one_data_write_per_consumer() {
        let pubkey = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let mut l1 = [0; 186];
        l1[..40].fill(42);
        l1[149..].fill(42);
        let mut er = l1;
        er[41..137].fill(7);
        er[80] = 0;
        er[137..145].copy_from_slice(&1_100_061_280_949_u64.to_le_bytes());
        er[145..149].copy_from_slice(&1_u32.to_le_bytes());
        let diff = diff_for_account(
            pubkey,
            Some(account(&l1, 10, &owner)),
            account(&er, 10, &owner),
        );
        let delegated = HashSet::from([pubkey]);
        let legacy = build_settlement_plan(&diff, &delegated, 5, vec![]).unwrap();
        let plan = build_continuity_settlement_plan(&diff, &delegated, 5, vec![]).unwrap();

        assert_eq!(legacy.chunks.len(), 4);
        assert_eq!(
            plan.chunks.len(),
            1,
            "one Portal write for a small callback projection"
        );
        assert_eq!(plan.checksum, plan.recomputed_checksum());
        let chunk = &plan.chunks[0];
        assert_eq!(chunk.account, pubkey);
        let start = chunk.account_data_offset as usize;
        l1[start..start + chunk.data.len()].copy_from_slice(&chunk.data);
        assert_eq!(l1, er);
    }

    #[test]
    fn coalesced_data_never_exceeds_the_portal_chunk_limit() {
        let pubkey = Pubkey::new_unique();
        let mut l1 = vec![42; 2 * MAX_SETTLEMENT_CHUNK];
        let mut er = l1.clone();
        er[1] = 7;
        er[MAX_SETTLEMENT_CHUNK] = 8;
        er[MAX_SETTLEMENT_CHUNK + 1] = 9;
        let chunks = data_chunks_for_account(pubkey, &l1, &er, true);

        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].account_data_offset, 1);
        assert_eq!(chunks[0].data.len(), MAX_SETTLEMENT_CHUNK);
        assert_eq!(
            chunks[1].account_data_offset,
            (MAX_SETTLEMENT_CHUNK + 1) as u32
        );
        assert_eq!(chunks[1].data, vec![9]);
        for chunk in chunks {
            let start = chunk.account_data_offset as usize;
            l1[start..start + chunk.data.len()].copy_from_slice(&chunk.data);
        }
        assert_eq!(l1, er);
    }

    #[test]
    fn large_changed_range_is_split() {
        let pubkey = Pubkey::new_unique();
        let l1_data = vec![0; MAX_SETTLEMENT_CHUNK + 1];
        let er_data = vec![1; MAX_SETTLEMENT_CHUNK + 1];
        let chunks = data_chunks_for_account(pubkey, &l1_data, &er_data, false);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].account_data_offset, 0);
        assert_eq!(chunks[0].data.len(), MAX_SETTLEMENT_CHUNK);
        assert_eq!(chunks[1].account_data_offset, MAX_SETTLEMENT_CHUNK as u32);
        assert_eq!(chunks[1].data.len(), 1);
    }

    #[test]
    fn data_only_diff_builds_chunks_without_unsupported_changes() {
        let pubkey = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let diff = diff_for_account(
            pubkey,
            Some(account(&[0, 0, 0], 10, &owner)),
            account(&[0, 7, 8], 10, &owner),
        );
        let delegated_accounts = HashSet::from([pubkey]);

        let plan = build_settlement_plan(&diff, &delegated_accounts, 5, vec![]).unwrap();

        assert_eq!(plan.chunks.len(), 1);
        assert_eq!(plan.owner_changes, vec![]);
        assert_eq!(plan.lamport_changes, vec![]);
        assert_eq!(plan.unsupported_changes, vec![]);
    }

    #[test]
    fn owner_diff_builds_owner_settlement() {
        let pubkey = Pubkey::new_unique();
        let l1_owner = Pubkey::new_unique();
        let er_owner = Pubkey::new_unique();
        let diff = diff_for_account(
            pubkey,
            Some(account(&[1], 10, &l1_owner)),
            account(&[1], 10, &er_owner),
        );
        let delegated_accounts = HashSet::from([pubkey]);

        let plan = build_settlement_plan(&diff, &delegated_accounts, 5, vec![]).unwrap();

        assert_eq!(plan.chunks, vec![]);
        assert_eq!(
            plan.owner_changes,
            vec![AccountOwnerSettlement {
                account: pubkey,
                owner: er_owner,
            }]
        );
        assert_eq!(plan.unsupported_changes, vec![]);
    }

    #[test]
    fn invariant_l1_surplus_builds_lamport_settlement() {
        let delegated = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let diff = diff_for_account(
            delegated,
            Some(account(&[], 11, &owner)),
            account(&[], 10, &owner),
        );
        let plan = build_settlement_plan(&diff, &HashSet::from([delegated]), 5, vec![]).unwrap();
        assert!(!plan.has_unsupported_changes());
        assert_eq!(
            plan.lamport_changes,
            vec![AccountLamportsSettlement {
                account: delegated,
                lamports: 10
            }]
        );
    }

    #[test]
    fn invariant_surplus_with_receipt_payout_uses_pre_payout_target() {
        let delegated = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let diff = diff_for_account(
            delegated,
            Some(account(&[], 11, &owner)),
            account(&[], 15, &owner),
        );
        let plan = build_settlement_plan(
            &diff,
            &HashSet::from([delegated]),
            5,
            vec![ReceiptBalanceSettlement {
                receipt: Pubkey::new_unique(),
                er_source: Pubkey::new_unique(),
                l1_recipient: delegated,
                balance: 95,
                withdrawn: 5,
                payout_lamports: 5,
            }],
        )
        .unwrap();
        assert!(!plan.has_unsupported_changes());
        assert_eq!(
            plan.lamport_changes,
            vec![AccountLamportsSettlement {
                account: delegated,
                lamports: 10
            }]
        );
    }

    #[test]
    fn invariant_lamport_instructions_bind_vault_and_resume_after_receipts() {
        let delegated = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let diff = diff_for_account(
            delegated,
            Some(account(&[1], 11, &owner)),
            account(&[2], 10, &owner),
        );
        let plan = build_settlement_plan(
            &diff,
            &HashSet::from([delegated]),
            5,
            vec![ReceiptBalanceSettlement {
                receipt: Pubkey::new_unique(),
                er_source: Pubkey::new_unique(),
                l1_recipient: Pubkey::new_unique(),
                balance: 95,
                withdrawn: 5,
                payout_lamports: 5,
            }],
        )
        .unwrap();
        let validator = Keypair::new();
        let portal = Pubkey::new_unique();
        let session = Pubkey::new_unique();
        let instructions = plan.portal_instructions(portal, session, validator.pubkey());
        let lamports = instructions
            .iter()
            .find(|instruction| instruction.data[0] == 12)
            .unwrap();
        assert_eq!(
            lamports.accounts.last().unwrap().pubkey,
            find_fee_vault_pda(&portal).0
        );
        assert_eq!(
            lamports.data.len(),
            1 + SettleAccountLamports::SERIALIZED_LEN + 32
        );
        assert_eq!(
            &lamports.data[1 + SettleAccountLamports::SERIALIZED_LEN..],
            &plan.lamport_accumulator_before()
        );
        let after_lamports =
            accumulate_lamports_checksum(plan.lamport_accumulator_before(), &delegated, 10);
        for accumulator in [after_lamports, plan.checksum] {
            let transactions = plan.portal_transactions_with_effect_commitment(
                portal,
                session,
                &validator,
                Hash::new_unique(),
                plan.checksum,
                Some(accumulator),
            );
            assert!(transactions
                .iter()
                .flat_map(|transaction| &transaction.message.instructions)
                .all(|instruction| instruction.data[0] != 12));
        }
        assert!(!plan.lamports_already_applied(plan.lamport_accumulator_before()));
    }

    #[test]
    fn net_zero_lamport_diff_builds_lamport_settlement() {
        let first = Pubkey::new_unique();
        let second = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let diff = ErStateDiff {
            accounts: vec![
                ErStateDiffAccount {
                    pubkey: first,
                    l1_account: Some(account(&[1], 10, &owner)),
                    er_account: account(&[1], 7, &owner),
                    l1_lt_hash: LtHash::identity(),
                    er_lt_hash: LtHash::identity(),
                },
                ErStateDiffAccount {
                    pubkey: second,
                    l1_account: Some(account(&[2], 20, &owner)),
                    er_account: account(&[2], 23, &owner),
                    l1_lt_hash: LtHash::identity(),
                    er_lt_hash: LtHash::identity(),
                },
            ],
            lt_hash: LtHash::identity(),
        };
        let delegated_accounts = HashSet::from([first, second]);

        let plan = build_settlement_plan(&diff, &delegated_accounts, 5, vec![]).unwrap();

        assert_eq!(plan.chunks, vec![]);
        assert_eq!(plan.owner_changes, vec![]);
        assert_eq!(
            plan.lamport_changes,
            vec![
                AccountLamportsSettlement {
                    account: first,
                    lamports: 7,
                },
                AccountLamportsSettlement {
                    account: second,
                    lamports: 23,
                },
            ]
        );
        assert_eq!(plan.unsupported_changes, vec![]);
    }

    #[test]
    fn receipt_payout_covering_delegated_lamport_increase_is_supported() {
        let er_source = Pubkey::new_unique();
        let delegated = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let diff = diff_for_account(
            delegated,
            Some(account(&[], 10, &owner)),
            account(&[], 15, &owner),
        );
        let delegated_accounts = HashSet::from([delegated]);
        let receipt = ReceiptBalanceSettlement {
            receipt: Pubkey::new_unique(),
            er_source,
            l1_recipient: delegated,
            balance: 95,
            withdrawn: 5,
            payout_lamports: 5,
        };

        let plan =
            build_settlement_plan(&diff, &delegated_accounts, 5, vec![receipt.clone()]).unwrap();

        assert_eq!(plan.lamport_changes, vec![]);
        assert_eq!(plan.receipt_balances, vec![receipt]);
        assert_eq!(plan.unsupported_changes, vec![]);
    }

    #[test]
    fn receipt_payout_must_cover_delegated_lamport_deficit() {
        let er_source = Pubkey::new_unique();
        let delegated = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let delegated_accounts = HashSet::from([delegated]);

        for (er_lamports, payout_lamports) in [(16, 5), (14, 3)] {
            let diff = diff_for_account(
                delegated,
                Some(account(&[], 10, &owner)),
                account(&[], er_lamports, &owner),
            );
            let plan = build_settlement_plan(
                &diff,
                &delegated_accounts,
                5,
                vec![ReceiptBalanceSettlement {
                    receipt: Pubkey::new_unique(),
                    er_source,
                    l1_recipient: delegated,
                    balance: 95,
                    withdrawn: payout_lamports,
                    payout_lamports,
                }],
            )
            .unwrap();

            assert_eq!(plan.chunks, vec![]);
            assert_eq!(plan.lamport_changes, vec![]);
            assert_eq!(
                plan.unsupported_changes,
                vec![SettlementUnsupportedChange::LamportsChanged {
                    account: delegated,
                    l1_lamports: 10,
                    er_lamports,
                }]
            );
        }
    }

    #[test]
    fn unsupported_lamport_diff_does_not_block_independent_receipt_payout() {
        use borsh::BorshDeserialize;

        let dirty_delegated = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let er_source = Pubkey::new_unique();
        let l1_recipient = Pubkey::new_unique();
        let diff = diff_for_account(
            dirty_delegated,
            Some(account(&[], 100, &owner)),
            account(&[], 140, &owner),
        );
        let delegated_accounts = HashSet::from([dirty_delegated]);
        let receipt = ReceiptBalanceSettlement {
            receipt: Pubkey::new_unique(),
            er_source,
            l1_recipient,
            balance: 999,
            withdrawn: 10,
            payout_lamports: 10,
        };

        let plan =
            build_settlement_plan(&diff, &delegated_accounts, 5, vec![receipt.clone()]).unwrap();

        assert_eq!(plan.chunks, vec![]);
        assert_eq!(plan.lamport_changes, vec![]);
        assert_eq!(plan.receipt_balances, vec![receipt]);
        assert_eq!(
            plan.unsupported_changes,
            vec![SettlementUnsupportedChange::LamportsChanged {
                account: dirty_delegated,
                l1_lamports: 100,
                er_lamports: 140,
            }]
        );

        let instructions = plan.portal_instructions(
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        assert_eq!(instructions.len(), 3);
        assert!(matches!(
            PortalInstruction::try_from_slice(&instructions[0].data).unwrap(),
            PortalInstruction::BeginSettlement(_)
        ));
        assert!(matches!(
            PortalInstruction::try_from_slice(&instructions[1].data).unwrap(),
            PortalInstruction::SettleDepositReceipt(_)
        ));
        assert!(matches!(
            PortalInstruction::try_from_slice(&instructions[2].data).unwrap(),
            PortalInstruction::FinishSettlement(_)
        ));
    }

    #[test]
    fn unsupported_non_data_diff_is_reported_and_not_partially_settled() {
        let pubkey = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let diff = diff_for_account(
            pubkey,
            Some(account(&[0], 10, &owner)),
            account(&[9], 11, &owner),
        );
        let delegated_accounts = HashSet::from([pubkey]);

        let plan = build_settlement_plan(&diff, &delegated_accounts, 5, vec![]).unwrap();

        assert_eq!(plan.chunks, vec![]);
        assert_eq!(
            plan.unsupported_changes,
            vec![SettlementUnsupportedChange::LamportsChanged {
                account: pubkey,
                l1_lamports: 10,
                er_lamports: 11,
            }]
        );
        assert!(plan
            .portal_instructions(
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique()
            )
            .is_empty());
    }

    #[test]
    fn unsupported_realloc_and_new_accounts_are_reported() {
        let reallocated = Pubkey::new_unique();
        let created = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let diff = ErStateDiff {
            accounts: vec![
                ErStateDiffAccount {
                    pubkey: reallocated,
                    l1_account: Some(account(&[0], 10, &owner)),
                    er_account: account(&[0, 1], 10, &owner),
                    l1_lt_hash: LtHash::identity(),
                    er_lt_hash: LtHash::identity(),
                },
                ErStateDiffAccount {
                    pubkey: created,
                    l1_account: None,
                    er_account: account(&[1], 10, &owner),
                    l1_lt_hash: LtHash::identity(),
                    er_lt_hash: LtHash::identity(),
                },
            ],
            lt_hash: LtHash::identity(),
        };
        let delegated_accounts = HashSet::from([reallocated, created]);

        let plan = build_settlement_plan(&diff, &delegated_accounts, 5, vec![]).unwrap();

        assert_eq!(plan.chunks, vec![]);
        assert_eq!(
            plan.unsupported_changes,
            vec![
                SettlementUnsupportedChange::DataLengthChanged {
                    account: reallocated,
                    l1_len: 1,
                    er_len: 2,
                },
                SettlementUnsupportedChange::MissingL1Account { account: created },
            ]
        );
    }

    #[test]
    fn receipt_checksum_changes_with_l1_recipient() {
        let er_source = Pubkey::new_unique();
        let balance = 10;
        let withdrawn = 3;
        let payout_lamports = 3;
        let checksum_a = accumulate_receipt_checksum(
            initial_settlement_checksum(1),
            &er_source,
            &Pubkey::new_unique(),
            balance,
            withdrawn,
            payout_lamports,
        );
        let checksum_b = accumulate_receipt_checksum(
            initial_settlement_checksum(1),
            &er_source,
            &Pubkey::new_unique(),
            balance,
            withdrawn,
            payout_lamports,
        );

        assert_ne!(checksum_a, checksum_b);
    }

    #[test]
    fn token_withdrawal_changes_settlement_checksum() {
        let token = TokenWithdrawalSettlement {
            bridge_program: Pubkey::new_unique(),
            session_bridge: Pubkey::new_unique(),
            er_token_account: Pubkey::new_unique(),
            vault: Pubkey::new_unique(),
            vault_token_account: Pubkey::new_unique(),
            l1_destination_token_account: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            token_program: Pubkey::new_unique(),
            amount: 9,
            withdrawn: 12,
            decimals: 6,
        };
        let plan = SettlementPlan {
            er_slot: 1,
            checksum: [0; 32],
            chunks: vec![],
            owner_changes: vec![],
            lamport_changes: vec![],
            receipt_balances: vec![],
            token_withdrawals: vec![token.clone()],
            unsupported_changes: vec![],
        };
        let expected = hashv(&[
            &initial_settlement_checksum(plan.er_slot),
            b"token_withdrawal",
            token.bridge_program.as_ref(),
            token.session_bridge.as_ref(),
            token.er_token_account.as_ref(),
            token.vault.as_ref(),
            token.vault_token_account.as_ref(),
            token.l1_destination_token_account.as_ref(),
            token.mint.as_ref(),
            token.token_program.as_ref(),
            &token.amount.to_le_bytes(),
            &token.withdrawn.to_le_bytes(),
            &[token.decimals],
        ])
        .to_bytes();

        assert_eq!(plan.recomputed_checksum(), expected);
    }

    #[test]
    fn empty_plan_emits_no_instructions() {
        let plan = SettlementPlan {
            er_slot: 1,
            checksum: [0; 32],
            chunks: vec![],
            owner_changes: vec![],
            lamport_changes: vec![],
            receipt_balances: vec![],
            token_withdrawals: vec![],
            unsupported_changes: vec![],
        };
        assert!(plan
            .portal_instructions(
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique()
            )
            .is_empty());
        let portal_program_id = Pubkey::new_unique();
        let session_pda = Pubkey::new_unique();
        let commitment = CheckpointCommitmentV1 {
            version: 1,
            session: session_pda,
            er_slot: plan.er_slot,
            step_count: 16,
            previous_state_root: [1; 32],
            new_state_root: [2; 32],
            trace_root: [3; 32],
            transaction_effect_root: [4; 32],
            readonly_l1_root: [5; 32],
            da_commitment: [6; 32],
            effect_commitment: [7; 32],
        };
        assert!(
            plan.checkpoint_proposal_transaction(
                portal_program_id,
                session_pda,
                &Keypair::new(),
                Hash::new_unique(),
                10,
                &commitment,
            )
            .is_some(),
            "token-only settlement still needs a checkpoint proposal",
        );
    }

    #[test]
    fn unsupported_changes_do_not_block_supported_portal_submission() {
        let supported_account = Pubkey::new_unique();
        let unsupported_account = Pubkey::new_unique();
        let plan = SettlementPlan {
            er_slot: 42,
            checksum: [7; 32],
            chunks: vec![SettlementChunk {
                account: supported_account,
                account_data_offset: 0,
                data: vec![1],
            }],
            owner_changes: vec![],
            lamport_changes: vec![],
            receipt_balances: vec![],
            token_withdrawals: vec![],
            unsupported_changes: vec![SettlementUnsupportedChange::LamportsChanged {
                account: unsupported_account,
                l1_lamports: 1,
                er_lamports: 2,
            }],
        };
        let portal_program_id = Pubkey::new_unique();
        let session_pda = Pubkey::new_unique();
        let validator = Keypair::new();

        assert!(!plan
            .portal_instructions(portal_program_id, session_pda, validator.pubkey())
            .is_empty());
        assert!(!plan
            .portal_transactions(
                portal_program_id,
                session_pda,
                &validator,
                Hash::new_unique()
            )
            .is_empty());
    }

    #[test]
    fn oversized_single_settlement_instruction_blocks_batches() {
        let validator = Keypair::new();
        let oversized_instruction = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![AccountMeta::new_readonly(validator.pubkey(), true)],
            data: vec![0; PACKET_DATA_SIZE],
        };

        assert!(
            split_settlement_instruction_batches(vec![oversized_instruction], &validator)
                .is_empty()
        );
    }

    #[test]
    fn large_settlement_plan_must_not_build_oversized_transaction() {
        let portal_program_id = Pubkey::new_unique();
        let session_pda = Pubkey::new_unique();
        let validator = Keypair::new();
        let plan = SettlementPlan {
            er_slot: 42,
            checksum: [7; 32],
            chunks: (0..3)
                .map(|index| SettlementChunk {
                    account: Pubkey::new_unique(),
                    account_data_offset: (index * MAX_SETTLEMENT_CHUNK) as u32,
                    data: vec![index as u8; MAX_SETTLEMENT_CHUNK],
                })
                .collect(),
            owner_changes: vec![],
            lamport_changes: vec![],
            receipt_balances: vec![],
            token_withdrawals: vec![],
            unsupported_changes: vec![],
        };

        let transactions = plan.portal_transactions(
            portal_program_id,
            session_pda,
            &validator,
            Hash::new_unique(),
        );

        assert!(transactions.len() > 1, "large settlement should be split");
        for transaction in transactions {
            let transaction_size = bincode::serialized_size(&transaction).unwrap() as usize;
            assert!(
                transaction_size <= PACKET_DATA_SIZE,
                "settlement transaction size {transaction_size} exceeds packet limit \
                 {PACKET_DATA_SIZE}"
            );
        }
    }

    #[test]
    fn portal_transaction_keeps_settlement_instructions_atomic_and_ordered() {
        use borsh::BorshDeserialize;

        let portal_program_id = Pubkey::new_unique();
        let session_pda = Pubkey::new_unique();
        let validator = Keypair::new();
        let plan = SettlementPlan {
            er_slot: 42,
            checksum: [7; 32],
            chunks: vec![
                SettlementChunk {
                    account: Pubkey::new_unique(),
                    account_data_offset: 0,
                    data: vec![1, 2, 3],
                },
                SettlementChunk {
                    account: Pubkey::new_unique(),
                    account_data_offset: MAX_SETTLEMENT_CHUNK as u32,
                    data: vec![4],
                },
            ],
            owner_changes: vec![],
            lamport_changes: vec![],
            receipt_balances: vec![ReceiptBalanceSettlement {
                receipt: Pubkey::new_unique(),
                er_source: Pubkey::new_unique(),
                l1_recipient: Pubkey::new_unique(),
                balance: 9,
                withdrawn: 0,
                payout_lamports: 0,
            }],
            token_withdrawals: vec![],
            unsupported_changes: vec![],
        };

        let transactions = plan.portal_transactions(
            portal_program_id,
            session_pda,
            &validator,
            Hash::new_unique(),
        );
        assert!(transactions
            .iter()
            .all(|transaction| transaction.signatures.len() == 1));
        let instructions = transactions
            .iter()
            .flat_map(|transaction| transaction.message.instructions.iter())
            .collect::<Vec<_>>();

        assert_eq!(instructions.len(), 5);
        assert!(matches!(
            PortalInstruction::try_from_slice(&instructions[0].data).unwrap(),
            PortalInstruction::BeginSettlement(_)
        ));
        assert!(matches!(
            PortalInstruction::try_from_slice(&instructions[1].data).unwrap(),
            PortalInstruction::WriteSettlementChunk(_)
        ));
        assert!(matches!(
            PortalInstruction::try_from_slice(&instructions[2].data).unwrap(),
            PortalInstruction::WriteSettlementChunk(_)
        ));
        assert!(matches!(
            PortalInstruction::try_from_slice(&instructions[3].data).unwrap(),
            PortalInstruction::SettleDepositReceipt(_)
        ));
        assert!(matches!(
            PortalInstruction::try_from_slice(&instructions[4].data).unwrap(),
            PortalInstruction::FinishSettlement(_)
        ));
    }

    #[test]
    fn checkpoint_bound_empty_plan_finishes_without_effects() {
        use borsh::BorshDeserialize;
        let mut plan = SettlementPlan {
            er_slot: 9,
            checksum: [0; 32],
            chunks: vec![],
            owner_changes: vec![],
            lamport_changes: vec![],
            receipt_balances: vec![],
            token_withdrawals: vec![],
            unsupported_changes: vec![],
        };
        plan.checksum = plan.recomputed_checksum();
        let validator = Keypair::new();
        let portal = Pubkey::new_unique();
        let session = Pubkey::new_unique();
        assert!(plan
            .portal_instructions(portal, session, validator.pubkey())
            .is_empty());
        assert!(plan
            .portal_transactions(portal, session, &validator, Hash::new_unique())
            .is_empty());
        assert!(plan
            .portal_retry_transactions_after_begin(portal, session, &validator, Hash::new_unique())
            .is_empty());
        assert!(plan
            .portal_instruction_batches(portal, session, &validator, true)
            .is_empty());
        for include_begin in [true, false] {
            let transactions = plan.portal_transactions_with_effect_commitment(
                portal,
                session,
                &validator,
                Hash::new_unique(),
                [7; 32],
                (!include_begin).then(|| initial_settlement_checksum(plan.er_slot)),
            );
            let instructions: Vec<_> = transactions
                .iter()
                .flat_map(|tx| &tx.message.instructions)
                .map(|ix| PortalInstruction::try_from_slice(&ix.data).unwrap())
                .collect();
            assert_eq!(instructions.len(), if include_begin { 2 } else { 1 });
            if include_begin {
                assert!(
                    matches!(&instructions[0], PortalInstruction::BeginSettlement(value) if value.effect_commitment == [7; 32])
                );
            }
            assert!(matches!(
                instructions.last().unwrap(),
                PortalInstruction::FinishSettlement(_)
            ));
        }
        plan.unsupported_changes
            .push(SettlementUnsupportedChange::TooManyLamportChanges {
                count: MAX_SETTLEMENT_LAMPORT_ACCOUNTS + 1,
                max: MAX_SETTLEMENT_LAMPORT_ACCOUNTS,
            });
        assert!(plan
            .portal_transactions_with_effect_commitment(
                portal,
                session,
                &validator,
                Hash::new_unique(),
                [7; 32],
                None,
            )
            .is_empty());
    }
}
