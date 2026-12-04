### Fixed

- Wiping an account whose independent keychain or SQLCipher database credential deletion fails after the directory wipe commits now persists an owner-only cleanup journal under `.pending-credential-cleanups/` and retries it automatically on exclusive app startup or subsequent `AccountHome` mutations once the credential store is available, instead of stranding the credential and blocking later re-import.
