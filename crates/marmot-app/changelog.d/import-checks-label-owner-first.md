### Fixed

- **Importing a key no longer touches a different account stored under its label (`marmot-app`)**: The legacy-setup check at the start of an import looked the account up by the key's public-key label and acted on whatever record it found there, without checking that the record belongs to that key. When another key's older, journal-less account sat under that label, the check wrote that account's KeyPackage cutover marker and returned `AccountSetupRecoveryRequired`. The check now returns `IdentityKeyMismatch` before it opens the database or writes anything.
