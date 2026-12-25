-- No row means no override; a NULL endpoint in the singleton means explicit Off.
-- Proxy credentials are stored sealed: ChaCha20-Poly1305 under this root's
-- network policy key, which lives in the platform keyring. Nothing secret is
-- stored in plaintext here.
CREATE TABLE network_policy_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    proxy_endpoint TEXT CHECK (proxy_endpoint IS NULL OR (typeof(proxy_endpoint) = 'text' AND length(proxy_endpoint) > 0)),
    tor_egress INTEGER NOT NULL CHECK (tor_egress IN (0, 1)),
    credential_nonce BLOB CHECK (credential_nonce IS NULL OR (typeof(credential_nonce) = 'blob' AND length(credential_nonce) = 12)),
    credential_ciphertext BLOB CHECK (credential_ciphertext IS NULL OR (typeof(credential_ciphertext) = 'blob' AND length(credential_ciphertext) >= 16)),
    -- A random token unique to each save, so a process can tell its own save
    -- from a later identical one, even in a replaced or restored database.
    save_token TEXT NOT NULL CHECK (typeof(save_token) = 'text' AND length(save_token) > 0),
    CHECK ((credential_nonce IS NULL) = (credential_ciphertext IS NULL)),
    CHECK (proxy_endpoint IS NOT NULL OR (tor_egress = 0 AND credential_ciphertext IS NULL))
);

-- The keyring entry holding this root's network policy key, and the keyring
-- service it was written under. Created once, before the first sealed
-- credential, and kept for the life of the root: saves never write or delete
-- keyring entries, so no per-save secret can be orphaned or go stale.
CREATE TABLE network_policy_key (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    key_id TEXT NOT NULL CHECK (typeof(key_id) = 'text' AND length(key_id) > 0),
    service TEXT NOT NULL CHECK (typeof(service) = 'text' AND length(service) > 0)
);
