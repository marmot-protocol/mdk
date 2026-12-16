### Fixed

- Scrub deleted `app_events` plaintext, `imeta` tags, dependent edits, and media references immediately on published local user delete and eagerly on peers once convergence rollback eligibility (`max_rewind_commits`) passes across inbound syncs, outbound commits, terminal group transitions, and startup reconciliation (#4433).
- `AppClient::sweep_expired_retention` and `AppClient::next_retention_sweep_due` now prune already-read (and own sent / blocked-sender) expired messages even when newer unread expired messages remain in the same group, deferring only once every remaining expired row is unread (#4433).
