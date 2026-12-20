### Added

- Extended `wn relays health` (`--json` and plain output) with per-row NIP-11 `capabilities` (concise human capability pills for size limit, PoW, restrictions, negentropy, and `terminal_safe_text`-sanitized `name`/`software`/`version`) and the three NIP-11 warning kinds (`relay_event_limit_too_small`, `inbox_relay_restricts_senders`, `relay_requires_high_pow`) (`#4637`).
