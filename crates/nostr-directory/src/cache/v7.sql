-- Per-account relay health observations for >=12h unreachability hysteresis
-- and warning dismissal / snooze state across restarts.
CREATE TABLE relay_health_observations (
    relay_url TEXT NOT NULL,
    probe_kind TEXT NOT NULL,
    last_healthy_unix INTEGER,
    first_unhealthy_unix INTEGER,
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    last_state TEXT NOT NULL,
    last_fault TEXT,
    checked_at_unix INTEGER NOT NULL,
    PRIMARY KEY (relay_url, probe_kind)
);

CREATE TABLE relay_warning_dismissals (
    warning_kind TEXT NOT NULL,
    affected_relays_fingerprint TEXT NOT NULL,
    severity TEXT NOT NULL,
    dismissed_at_unix INTEGER NOT NULL,
    expires_at_unix INTEGER NOT NULL,
    PRIMARY KEY (warning_kind, affected_relays_fingerprint)
);
