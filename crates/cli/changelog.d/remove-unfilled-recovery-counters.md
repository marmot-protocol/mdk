### Removed

- `wn daemon status --json` and `wn relay-stats --json` no longer list the four `account_delivery_recovery_*` counters
  under relay health. They always read zero.
