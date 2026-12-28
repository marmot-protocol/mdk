### Fixed

- When catching up on missed history, comparing what the app holds with a relay no longer waits five seconds if the relay is offline or drops the connection: the attempt ends at once and is retried later. A relay that is still connecting gets up to five seconds to finish. A slow comparison that keeps making progress may now run for up to seven and a half seconds instead of being cut at five (`#4966`).
