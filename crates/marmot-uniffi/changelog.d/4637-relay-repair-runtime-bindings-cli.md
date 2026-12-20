### Added

- Added `Marmot::propose_relay_repair` and `Marmot::apply_relay_repair` (`survives_cancellation`) along with
  `RelayRepairScopeFfi`, `RelayRepairModeFfi`, `RelayRepairTagDispositionFfi`, `RelayRepairReasonFfi`,
  `RelayRepairTagChangeFfi`, `RelayRepairEntryFfi`, `RelayRepairProposalFfi`, `RelayRepairApplyOutcomeFfi`,
  and `MarmotKitError::StaleRelayRepairProposal` for consent-gated 1-tap kind `10050` / `10002` relay repair
  (`#4637`).
