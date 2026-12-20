### Breaking changes

- `marmot-session`: Replace `AccountDeviceRuntime::set_reinit_phase2_by_host`, `set_reinit_phase2_tree_by_reference`, and `reinit_phase2_tree_by_reference` with `set_ratchet_tree_uploader` / `with_ratchet_tree_uploader` and `has_deployment_ratchet_tree_upload_endpoints` (backed by `cgka_traits::RatchetTreeBlobUploader`).

### Changed

- Lower `RATCHET_TREE_INLINE_THRESHOLD_BYTES` from 1 MiB to 64 KiB so `0xF2E1`-capable Welcomes above 64 KiB — including both post-quantum (`0x0020`) groups / `ReInit` Phase 2 successors and ordinary `0x0001` groups of modest size (typically four or more members with `0x8011` account-identity proofs) — deliver their ratchet tree via Blossom when upload endpoints are configured, falling back to inline on upload failure only when every eligible target relay explicitly advertises room.
- Unify out-of-band ratchet-tree delivery across all five Welcome producers (founding create, direct/plan invites, engine-drained queued `Invite` and `AddOwnAccountDevices` commits, `ReInit` Phase 2, and direct `AddOwnAccountDevices`) inside `marmot-session` via an injected `RatchetTreeBlobUploader` trait, replacing duplicated app-layer threshold/upload paths.
- Session-level callers requesting `OutboundRatchetTreeMode::ExternalReference` for `Invite` or empty-forwarded `AddOwnAccountDevices` while a group is unsettled now receive `SendResult::Queued` instead of an immediate `InvalidTransition` error (without an injected uploader, the queued intent drains inline and falls through normal relay size refusal checks).

### Fixed

- Queue unsettled `Invite` and empty-forwarded `AddOwnAccountDevices` sends cleanly into `queued_outbound_intents` in a single engine admission pass, re-evaluate live Policy A for resumed durable `Inline` invite-plan batches, upgrade drained queued intents to out-of-band `0xF2E1` ratchet-tree delivery at drain time, and apply bounded in-memory per-process exponential backoff (pausing follow-up queued intents in that group for up to ~75 s + jitter across 5 attempts while keeping inbound convergence live) with durable retirement (`ratchet_tree_blob_upload_failed`) if Blossom upload remains unavailable without explicit relay room for inline fallback.
