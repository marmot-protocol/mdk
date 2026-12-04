# Convergence mutation matrix

The surviving sentinels pair real production selectors
(`cgka_engine::convergence`), real `EngineHarnessSubject` outbound
acknowledgement transitions, or executable Stateright `LifecycleModel`
transitions against single-rule semantic mutants over minimal deterministic
witnesses. `tests/convergence_verification/mutation_adequacy.rs` requires every
row to change the adopted observation and keeps this table aligned with the
executable catalog. `.github/workflows/sanitizers-nightly.yml` defines a
standalone scheduled/dispatched `cargo-mutants` workflow for pure production
decision modules, which is not yet cited as active assurance evidence until
verified green.

| Mutation id | Changed rule | Primary killing layer | Production-shaped sentinel |
| --- | --- | --- | --- |
| `selector_comparison_order` | Raw depth precedes effective depth | Real `cgka_engine::convergence::select_canonical_branch` + reference differential | Tamarin policy corpus and `generated_policy_cases_match_selector` |
| `witness_sender_epoch_deduplication` | Repeated messages count as distinct senders | Real `cgka_engine::convergence::select_canonical_branch` + reference differential | Witness scoring properties and same-sender duplicate campaigns |
| `app_witness_admission_removal` | Valid app witnesses are ignored | Real `cgka_engine::convergence::select_canonical_branch` A/B + reference differential | Adversarial reliability witness-policy campaign and `witness_mode_is_a_first_class_input_not_a_policy_rewrite` |
| `cutoff_boundary_admission` | Exact rewind boundary is excluded | Real `cgka_engine::convergence::{is_branch_eligible, select_canonical_branch}` boundary + reference differential | Retained-anchor and rollback-horizon canonicalization tests |
| `frozen_member_persistence` | Crash discards the durable frozen revision together with volatile staged state | Executable Rust Stateright `LifecycleModel` mutation transition | TLC/Stateright durable/volatile recovery checks and durable convergence-phase kill matrix |
| `scheduler_deadline_rearm` | New input after settlement does not re-arm | Executable Rust Stateright `LifecycleModel` mutation transition | Virtual-time re-arm and deferred-input scheduler regressions |
| `publication_acknowledgement` | Accepted publication remains pending | Real `EngineHarnessSubject` acknowledgement plus structural pending-work observation | Lost/duplicate acknowledgement and no-pending-work checks |

Retired synthetic sentinels (previously false assurance over hardcoded literals, post-run projection rewrites, or simulator-only state):
- `output_invalidation` (returned a hardcoded `ReferenceDisposition` literal)
- `retained_history_expiration_boundary` (returned a hardcoded `ReferenceDisposition` literal; covered by retained-history/rollback-horizon regression tests, with standalone `cargo-mutants` on `recovery_coverage.rs` defined in `.github/workflows/sanitizers-nightly.yml`)
- `group_profile_projection` (rewrote captured trace output post-execution; covered by `group-profile-update/v1`, `prop_convergence_under_intent_sequence`, and adapter profile checks)
- `provisional_winner_terminalization` (tested only simulator-local `RouteLifecycleStateV1`; replaced by reconsiderable-loser engine regressions)
