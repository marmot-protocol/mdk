### Breaking changes

- `cgka-traits`: removed the deprecated `StaleReason` variants (`AlreadySeen`, `NotForThisClient`, `UnknownGroup`, `OwnEcho`, `SelfEvicted`, `Quarantined`) and `GROUP_ENCRYPTED_MEDIA_COMPONENT*` aliases.
- `cgka-engine` / `marmot-session` / `marmot-app` / `cgka-conformance-simulator`: retired the `pq-ciphersuites-experimental` Cargo feature; post-quantum ciphersuites are now built unconditionally in `cgka-engine` (classical-only runtime policies remain configurable via `EngineBuilder::supported_ciphersuites`).
- `marmot-forensics`: removed the frozen `v1`–`v4` audit JSON schemas and the legacy `v4` `JsonlRecorder` writer (`open`, `open_with_account_ref`, `default_jsonl_path`, `AUDIT_LOG_SCHEMA_VERSION`, `AuditEvent`); use `JsonlRecorder::open_v5_with_account_ref` and `default_v5_jsonl_path`.
- `marmot-markdown`: folded the single-caller `marmot-markdown-ast` crate into `marmot_markdown::ast` and removed the `marmot-markdown-ast` workspace member.
- `transport-nostr-adapter` / `transport-nostr` / `nostr-directory` / `marmot-app`: removed the unused post-`#2660` `GroupMaintenance` / scoped-subscription transport APIs, the `acquire_history` / `NostrAcquisition*` wrapper (read-backs now call `FiniteRequests::fetch` directly), unused `nostr-directory` public APIs (`Directory::search_user_directory`, `UserDirectorySearch` re-exported from `marmot-app`, `Directory::resolve_member_key_packages`, `Directory::fetch_current_follow_list_for_account_id`), and unused internal helper methods.

### Removed

- Removed dead experiments (`experiments/relay-backend-probe`), historical/superseded architecture plans and reviews, abandoned CI measurement/experiment workflows, dead Odin install steps and markdown benchmark harnesses, `marmot-c/examples/nip46_smoke.rs`, unused simulator/campaign-runner tooling (`scenario_authoring`, `reference_subject`, `failure_corpus`, unbacked `VirtualMachine` backend), and redundant SQL DDL / repetitive seed bloat in `fuzz/`.
