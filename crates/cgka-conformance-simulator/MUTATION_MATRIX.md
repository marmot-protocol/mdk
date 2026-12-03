# Convergence mutation matrix

All mutants are simulator-only alternate rules over minimal deterministic
witnesses. `tests/convergence_verification/mutation_adequacy.rs` requires every row to change the adopted
observation and keeps this table exactly aligned with the executable catalog.

| Mutation id | Changed rule | Primary killing layer | Production-shaped sentinel |
| --- | --- | --- | --- |
| `selector_comparison_order` | Raw depth precedes effective depth | Independent reference differential | Tamarin policy corpus and `generated_policy_cases_match_selector` |
| `witness_sender_epoch_deduplication` | Repeated messages count as distinct senders | Independent reference differential | Witness scoring properties and same-sender duplicate campaigns |
| `app_witness_admission_removal` | Valid app witnesses are ignored | Witness enabled/disabled A/B | Adversarial reliability witness-policy campaign and `witness_mode_is_a_first_class_input_not_a_policy_rewrite` |
| `cutoff_boundary_admission` | Exact rewind boundary is excluded | Reference/canonicalizer boundary | Retained-anchor and rollback-horizon canonicalization tests |
| `frozen_member_persistence` | Crash discards the durable frozen revision together with volatile staged state | Executable Rust lifecycle mutation transition | TLC/Stateright durable/volatile recovery checks and durable convergence-phase kill matrix |
| `scheduler_deadline_rearm` | New input after settlement does not re-arm | Executable Rust lifecycle mutation transition | Virtual-time re-arm and deferred-input scheduler regressions |
| `output_invalidation` | Losing-branch projected output survives | Shared reference evaluation plus application oracle | Losing-app parking/invalidation and exact projection checks |
| `publication_acknowledgement` | Accepted publication remains pending | Real `ReferenceModelSubject` acknowledgement plus structural pending-work observation | Lost/duplicate acknowledgement and no-pending-work checks |
| `retained_history_expiration_boundary` | Exact retention boundary expires early | Shared reference evaluation plus canonicalizer boundary | Past-epoch, proposal-expiry, and retained-relay boundary tests |
| `group_profile_projection` | Accepted profile commit advances while the public projection remains stale | Real engine-vector execution plus portable expected-value group-profile oracle | Engine vector `group-profile-update/v1`; separate app-runtime and process profile smoke tests cover those adapters |
| `provisional_winner_terminalization` | A volatile route terminalizes its provisional winner instead of reconsidering the complete durable branch set | Bounded abstract route-lifecycle sentinel; not a production differential | Reconsiderable-loser engine regressions `incumbent_committer_defers_to_deeper_convergence_branch` and `rival_win_leaves_displaced_own_commit_reconsiderable`, plus the landed cross-route recovery campaigns |
