### Security

- Added migration `0261_salted_push_token_fingerprints` to rewrite legacy unsalted `push_registration.token_fingerprint` values to account-salted local fingerprints and queue re-shares for active non-reinitialized joined groups when native push is enabled.
