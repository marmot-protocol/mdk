### Changed

- `wn media upload` without `--server` now preserves group endpoint order for primary uploads and performs a bounded best-effort mirror of the ciphertext to a receiver-fetchable deployment media server (preferring one also in group endpoints, skipped when the primary is already in the deployment's receiver-fetchable `.bin` endpoint set), updating the `--server` help text and endpoint documentation to match (`#4626`).
