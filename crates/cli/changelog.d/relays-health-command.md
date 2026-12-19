### Added

- `wn relays health` (alias `wn relay health`) inspects an account's relay health (`inbox_list`,
  `falls_back_to_defaults`, `highest_severity`, per-relay `rows`, and prioritized `warnings`) from held lists, dial
  policy, and live `wnd` state without dialing. Pass `--check` to actively probe allowed inbox relays (returning
  `relay_check_running` when a daemon check is already in flight) and `--json` for structured output.
