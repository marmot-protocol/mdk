### Changed

- The account worker's published read state is now mark-driven: a worker turn that only wakes the loop publishes
  without reading SQLite, a broadcast of a sync summary publishes once instead of once per event, and a delivery of
  application messages for already-known groups rechecks the group entries in memory without rereading the account
  answers. Plain application messages for a known group no longer reload the group's context components (a group
  whose last projection failed still takes the full projection until one succeeds), plaintext retention is pruned once
  per group per batch, the group mirror is indexed by group id, and woken retained sends are saved in one transaction.
- Blossom uploads, downloads, redirects and an account's avatar fetches reuse one connection pool per account transport
  and timeout profile, behind a dial-safety DNS resolver that vets every address before it is dialed, instead of
  building an HTTP client per request. Account transports never share connections or TLS sessions; the account-less
  `download_profile_image` pools no connection and resumes no TLS session.
- NIP-46 requests are awaited on a Tokio oneshot with a Tokio timeout; the synchronous signer entry points (including
  the account-identity proof callback) and direct group archive, forget and delete writes no longer stall a
  multi-thread runtime's workers. Subscription setup reads and the stored-group wait run on the blocking pool.
