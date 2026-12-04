### Fixed

- Terminalize deterministic OpenMLS wire, framing, signature, and decryption rejections across `Application`, `Proposal`, and `Commit` messages per-group (`Failed` / `Ignored`) instead of returning `EngineError::Backend` from direct ingest, preventing a single malformed group event from tearing down the account worker, dropping commands in healthy groups during reconnect backoff, or poison-looping on reopen (#4011).
