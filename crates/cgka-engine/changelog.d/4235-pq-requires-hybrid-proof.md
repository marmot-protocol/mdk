### Breaking changes

- `measure_reinit_phase2_before_commit` takes the `ReInitAccountProofTransition` the Commit will use, so it measures the Commit `prepare_reinit_commit_with_account_proof_transition` stages (#4235).

### Added

- `reinit_upgrade_account_proof_transition`: the transition an upgrade should request, `RequireV3Only` when the target is post-quantum and every offer and this device carry a valid `0x8011` proof, `Preserve` otherwise (#4235).
