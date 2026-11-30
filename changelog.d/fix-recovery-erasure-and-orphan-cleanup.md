### Fixed

- Purged all route-keyed recovery ledger, unit, fence, staged-event, loss-bound, and copy tables (plus relays referenced exclusively by deleted routes) atomically when routes are deleted, terminal groups are locally deleted, or groups are forgotten locally under `secure_delete`.
- Pruned empty retired `account_recovery_units` rows and aged unreferenced `account_recovery_relays` rows during retention pruning (`prune_recovery_coverage`) so dropped relays and routes do not accumulate permanently.
