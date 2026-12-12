### Changed

- Plain anonymous directory fetches (`DirectoryRelayPlane::fetch_events`, used by profile and relay-list refreshes) now reuse healthy per-relay connections through a bounded, idle-TTL-evicted pool (`MAX_IDLE_PLAIN_CONNECTIONS`, 30 s idle timeout, `reconnect(false)`, single zero-byte redial when a reused socket closes) instead of performing a fresh DNS, Happy Eyeballs, PQ-TLS 1.3, and WebSocket handshake on every call. Idle pooled sockets and their reaper tear down on `MarmotRelayPlane::shutdown()` and drop.
