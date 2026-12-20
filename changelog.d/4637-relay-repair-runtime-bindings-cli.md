### Added

- Added consent-gated 1-tap relay-list repair runtime methods `MarmotAppRuntime::propose_relay_repair` and
  `MarmotAppRuntime::apply_relay_repair`, along with `RelayRepairScope`, `RelayRepairMode`,
  `RelayRepairTagDisposition`, `RelayRepairReason`, `RelayRepairTagChange`, `RelayRepairEntry`,
  `RelayRepairProposal`, `RelayRepairApplyOutcome`, and `AppError::StaleRelayRepairProposal` (`#4637`).
- Retained bounded raw signed event metadata (`event_id`, `raw_tags`, `content`, `raw_event_truncated`) on
  cached kind `10050` / `10002` `AccountRelayListState` records so repair proposals preserve unknown tags and
  original event content losslessly without re-fetching over the network (`#4637`).
- Exposed consent-gated relay repair across `marmot-uniffi` (`propose_relay_repair`, `apply_relay_repair`),
  `marmot-c` (`marmot_propose_relay_repair`, `marmot_apply_relay_repair`, `marmot_relay_repair_proposal_free`,
  `marmot_relay_repair_apply_outcome_free`, `MARMOT_STATUS_STALE_RELAY_REPAIR_PROPOSAL`), and `wn relays repair`
  (`--scope all|inbox|nip65`, `--apply`, `--json`) (`#4637`).
