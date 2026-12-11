### Breaking changes

- `marmot_forensics::AuditGroupContext` adds `ciphersuite: Option<u16>`. The struct is not `#[non_exhaustive]`, so
  Rust callers that build it with a struct literal add the field or `..Default::default()` (#4239).

### Added

- v5 audit group contexts (`group_context` rows and a row's group record context) name the group's own MLS
  ciphersuite, so audit records can tell post-quantum groups apart. The engine context's `ciphersuite` still names
  the engine's primary suite. A v4 recorder drops the new field. The White Noise audit receiver must accept the field
  before a build that writes it ships (#4239).

### Fixed

- v5 audit rows keep the ReInit and post-quantum Welcome failure categories (`reinit_predecessor_mismatch`,
  `reinit_leaf_mismatch`, `reinit_deferred`, `reinit_deferred_capacity`, `reinit_offer_lapsed`,
  `reinit_authorization_failed`, `welcome_author_blocked`, `welcome_ratchet_tree_unavailable`) instead of writing them
  as `unclassified` (#4239).
