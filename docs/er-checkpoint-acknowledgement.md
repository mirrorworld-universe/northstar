# ER confirmations during checkpoint settlement

SessionV2 can durably queue up to 64 successor transitions while one sealed checkpoint settles on Solana. The sealed checkpoint needs a durable settlement plan before admitting more writes. A full queue still applies backpressure. `getErAdmissionStatus` is advisory; it does not reserve a place in the queue.

Each L1 checkpoint still contains at most 16 transitions. When the predecessor settles, Native seals the oldest queue prefix without splitting an ER slot. It constructs that checkpoint’s settlement plan from the sealed prefix state and payout effects, not the live overlay. Later writes cannot change an earlier checkpoint’s account projections or payouts. Checkpoints still commit and settle on L1 in order.

Restart recovers the sealed prefix and the bounded queue from the lineage capsule. Only the sealed prefix can match the next authenticated L1 head. A mismatched or invalidated predecessor still requires reconciliation; the runtime never promotes a successor to replace it. Do not roll back to a binary that cannot interpret the retained backlog.

An ER confirmation identifies a transaction in the rollup. It does not establish L1 settlement or irreversibility. The devnet confirmed-mode VRF signer independently rereads the exact request at ER `confirmed`; the historical settled-mode signer still requires finalized L1 membership. Queue admission alone does not authorize either proof.

Measure the request receipt and finalized ER callback separately. For a dependent sequence, include all between-draw waits in the total. Measure eventual L1 settlement separately. A short devnet run is not a production latency guarantee.
