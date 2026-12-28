### Fixed

- A relay that publishes no information document (NIP-11) and drops its connection just before the app asks it about a crowded second of missed history is now treated as unreachable for that attempt. It used to count as an answer that brought nothing, and enough of those paused fetching that history from the relay for an hour (`#4966`).
