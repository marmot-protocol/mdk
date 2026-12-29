### Breaking changes

- `cgka-traits`: added `StoredMessagePayload::StagedSiblingRecoveryWelcome`,
  `StoredMessagePayload::OutboundSiblingRecoveryWelcome`, and
  `PrivateKeyPackageKind::SiblingRecovery` to those exhaustive enums (`mdk#5252`).

### Added

- `cgka-traits`, `storage-sqlite`, and `cgka-engine`: added Phase 1 engine protocol types, bounded JSON codecs (`KIND_SIBLING_RECOVERY = 479`), coordinator probe evaluation, `RecoverMembers` staging, and durable owed delivery (`owed_sibling_recovery_welcomes`), durable other-account activity tracking (`cgka_group_other_account_activity`, migration `0270`), durable fail-closed `authored_group_mutation` tracking (`cgka_group_local_mutations`, migration `0271`), and hybrid-consent requester Welcome admission for sibling device-group healing while keeping unsolicited `kind 461` sibling Welcomes held on usable copies (`mdk#5252`).
