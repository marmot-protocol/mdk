### Breaking changes

- Removed `complete_reinit_phase2_with_ratchet_tree_mode`. Phase 2 by reference is now staged with `prepare_reinit_phase2_reference` (its encrypted tree blob stored before commit), committed with `commit_prepared_reinit_phase2` once the caller has attached locators, or dropped with `abort_prepared_reinit_phase2`; `measure_reinit_phase2_inline_welcomes` measures the inline Welcomes without committing. A crash between prepare and commit leaves `G_old`'s resumption PSK intact, and the next attempt discards the leftover state (#4191).
