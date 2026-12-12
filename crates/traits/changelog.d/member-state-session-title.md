### Added

- `MARMOT_APP_EVENT_KIND_MEMBER_STATE` (kind 491), `MEMBER_STATE_COMPONENT_ID` (`0x8015`) and `MEMBER_STATE_COMPONENT`
  (`marmot.group.member-state.v1`), a no-data capability a client advertises in KeyPackages and leaves when it applies
  per-member state. New `EngineError::AppMessageUnsupportedByMembers` refuses an application message whose kind some
  leaf in the epoch does not advertise applying (#3892).
