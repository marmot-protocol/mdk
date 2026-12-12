### Fixed

- Bound Blossom host DNS lookups (uploads, downloads, and profile-image fetches) at `BLOSSOM_CANDIDATE_STARTUP_TIMEOUT` (10 seconds) across both the per-origin lock wait and resolution on dedicated bounded OS-thread pools separate from Tokio's blocking pool (with profile-image lookups isolated in their own pool), returning `media host DNS lookup failed` and freeing staging and media permits promptly instead of waiting indefinitely on a stalled system resolver (`#4148`).
