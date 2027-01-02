### Breaking changes

- `cgka_traits::message::StoredMessagePayload::SignedOpenMlsWire` adds `provisional_losing_branch_withdrawal: bool` (binary tag `26` when `true`, keeping tag `3` unchanged when `false`) to durably record per-message provisional losing-branch withdrawal evidence for locally authored application messages.
- Account schema migration `0283_sent_losing_branch_invalidation_index` bumps the account schema version from 282 to 283, adding the partial index `idx_app_events_sent_invalidated` on `app_events`; older builds supporting only schema versions through 282 refuse to open the upgraded database.

### Fixed

- Withdraw the author's own application messages (chat messages, reactions, edits, deletes, and attachments) with `GroupEvent::AppMessageInvalidated { reason: LosingBranch }` once when their branch loses convergence while still within the rollback horizon, retain them in `ConvergenceDeferred` with durable per-message withdrawal evidence so their branch witness weight matches peers and survives restarts, and restore them on the author's timeline (both live on `GroupStateRevalidated` and on account open at any epoch) if a later convergence pass re-adopts that branch.
