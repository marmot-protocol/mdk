### Breaking changes

- Added four optional metadata fields (`event_id`, `raw_tags`, `content`, `raw_event_truncated`) to
  `nostr_directory::AccountRelayListState` to retain bounded raw kind `10050` / `10002` event payloads
  for lossless repair; callers constructing `AccountRelayListState` literals can use
  `AccountRelayListState::empty_for_kind(kind)` with struct-update syntax (`#4637`).
- Added `AppError::StaleRelayRepairProposal` to `marmot_app::AppError` (`#4637`).

### Added

- Added consent-gated 1-tap relay-list repair runtime methods `MarmotAppRuntime::propose_relay_repair` and
  `MarmotAppRuntime::apply_relay_repair`, along with `RelayRepairScope`, `RelayRepairMode`,
  `RelayRepairTagDisposition`, `RelayRepairReason`, `RelayRepairTagChange`, `RelayRepairEntry`,
  `RelayRepairProposal`, and `RelayRepairApplyOutcome` (`#4637`).
- Retained bounded raw signed event metadata on cached kind `10050` / `10002` `AccountRelayListState`
  records (and enabled same-timestamp metadata enrichment on refresh for pre-upgrade cache rows) so
  repair proposals preserve unknown tags and original event content losslessly without network I/O (`#4637`).
- Exposed consent-gated relay repair across `marmot-uniffi` (`propose_relay_repair`, `apply_relay_repair`),
  `marmot-c` (`marmot_propose_relay_repair`, `marmot_apply_relay_repair`, `marmot_relay_repair_proposal_free`,
  `marmot_relay_repair_apply_outcome_free`, `MARMOT_STATUS_STALE_RELAY_REPAIR_PROPOSAL`, and symbolic C enums),
  and `wn relays repair` (`--scope all|inbox|nip65`, `--apply --proposal-id <id>`, `--json`) (`#4637`).
