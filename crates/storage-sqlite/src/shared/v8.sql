-- Installation-wide cache of public NIP-11 relay information documents and
-- runtime-learned relay limits (mdk#4637). Contains strictly public relay
-- metadata with zero account-private provenance.
CREATE TABLE relay_nip11_cache (
    relay_url TEXT PRIMARY KEY CHECK (length(relay_url) > 0),
    status TEXT NOT NULL CHECK (status IN ('unfetched', 'available', 'unavailable', 'malformed')),
    fetched_at_unix INTEGER NOT NULL CHECK (fetched_at_unix >= 0),
    fresh_until_unix INTEGER NOT NULL CHECK (fresh_until_unix >= 0),
    max_limit INTEGER CHECK (max_limit IS NULL OR (max_limit BETWEEN 0 AND 4294967295)),
    negentropy INTEGER NOT NULL DEFAULT 0 CHECK (negentropy IN (0, 1)),
    max_message_length INTEGER CHECK (max_message_length IS NULL OR max_message_length >= 0),
    max_content_length INTEGER CHECK (max_content_length IS NULL OR max_content_length >= 0),
    min_pow_difficulty INTEGER CHECK (min_pow_difficulty IS NULL OR (min_pow_difficulty BETWEEN 0 AND 255)),
    auth_required INTEGER NOT NULL DEFAULT 0 CHECK (auth_required IN (0, 1)),
    payment_required INTEGER NOT NULL DEFAULT 0 CHECK (payment_required IN (0, 1)),
    restricted_writes INTEGER NOT NULL DEFAULT 0 CHECK (restricted_writes IN (0, 1)),
    max_event_tags INTEGER CHECK (max_event_tags IS NULL OR (max_event_tags BETWEEN 0 AND 4294967295)),
    created_at_lower_limit INTEGER CHECK (created_at_lower_limit IS NULL OR created_at_lower_limit >= 0),
    supported_nips_json TEXT NOT NULL DEFAULT '[]',
    name TEXT,
    software TEXT,
    version TEXT,
    learned_max_event_bytes INTEGER CHECK (learned_max_event_bytes IS NULL OR learned_max_event_bytes > 0),
    learned_max_event_fresh_until_unix INTEGER CHECK (learned_max_event_fresh_until_unix IS NULL OR learned_max_event_fresh_until_unix >= 0),
    learned_min_pow_difficulty INTEGER CHECK (learned_min_pow_difficulty IS NULL OR (learned_min_pow_difficulty BETWEEN 1 AND 255)),
    learned_min_pow_fresh_until_unix INTEGER CHECK (learned_min_pow_fresh_until_unix IS NULL OR learned_min_pow_fresh_until_unix >= 0),
    CHECK (status <> 'unfetched' OR (fetched_at_unix = 0 AND fresh_until_unix = 0)),
    CHECK ((learned_max_event_bytes IS NULL) = (learned_max_event_fresh_until_unix IS NULL)),
    CHECK ((learned_min_pow_difficulty IS NULL) = (learned_min_pow_fresh_until_unix IS NULL)),
    CHECK (
        status = 'available' OR (
            max_limit IS NULL
            AND negentropy = 0
            AND max_message_length IS NULL
            AND max_content_length IS NULL
            AND min_pow_difficulty IS NULL
            AND auth_required = 0
            AND payment_required = 0
            AND restricted_writes = 0
            AND max_event_tags IS NULL
            AND created_at_lower_limit IS NULL
            AND supported_nips_json = '[]'
            AND name IS NULL
            AND software IS NULL
            AND version IS NULL
        )
    )
);

CREATE INDEX idx_relay_nip11_cache_fresh_until
    ON relay_nip11_cache (fresh_until_unix, fetched_at_unix, relay_url);
