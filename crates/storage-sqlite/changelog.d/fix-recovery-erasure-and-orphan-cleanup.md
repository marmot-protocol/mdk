### Fixed

- Purged all route-keyed recovery tables (including `account_recovery_staged`, `account_recovery_coverage*`, `account_recovery_units*`, `account_delivery_loss_evidence_routes`, and `account_recovery_copy_*`) and exclusive `account_recovery_relays` rows on route deletion, terminal `delete_local_group_data`, `delete_group`, and `forget_group_local_data`.
- Pruned empty retired `account_recovery_units` rows and aged unreferenced `account_recovery_relays` rows in `prune_recovery_coverage`.
