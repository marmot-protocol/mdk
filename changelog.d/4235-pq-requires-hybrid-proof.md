### Breaking changes

- `cgka_engine::Engine::measure_reinit_phase2_before_commit` and `marmot_session::AccountDeviceSession::measure_reinit_phase2_before_commit` take the `ReInitAccountProofTransition` the Commit will use, and `AccountDeviceSession::prepare_reinit_commit` takes it too, so a measurement matches the Commit it precedes (#4235).

### Added

- `Engine::reinit_upgrade_account_proof_transition` and `AccountDeviceSession::reinit_upgrade_account_proof_transition`: `RequireV3Only` when an upgrade to a post-quantum suite would validate with every offer carrying `0x8011`, `Preserve` otherwise (#4235).

### Changed

- **Post-quantum chats require the hybrid account proof (`0x8011`)**: a new chat on a post-quantum ciphersuite is no longer pinned to the classical `0x8009` proof, so it requires `0x8011` when every founding member carries it. The automatic upgrade to a post-quantum suite also requires `0x8011`, without `0x8009`, when every member's offer carries it; while a member has none, the upgrade still goes ahead and keeps the chat's current proof. A post-quantum chat is push-v2-only either way, so the classical pin bought no push v1 compatibility (#4235).
