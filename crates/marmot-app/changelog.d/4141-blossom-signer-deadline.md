### Breaking changes

- `AppError` gains `ExternalSignerUnanswered(String)`, for a registered signer that did not answer a Blossom upload or delete authorization in time, distinct from `ExternalSignerUnavailable`. Only Blossom authorization returns it, in place of waiting forever; other signing paths report a signer that does not answer as before. Handle it in exhaustive matches (`#4141`).

### Added

- `EXTERNAL_SIGNER_UNANSWERED`, carried in a signer error when the signer never answered: a NIP-46 request that timed out, or a host adapter that refused a Blossom authorization because the host still owes earlier callbacks (`#4141`).

### Fixed

- Blossom authorization no longer waits forever for an account signer that never answers (`#4141`). After three minutes, longer than the approval windows signers give the user (Amber's 120 seconds, a NIP-46 request's 90), Blossom uploads and deletes fail with `ExternalSignerUnanswered`, so a file upload releases its media permit and staging. A NIP-46 request timeout, or a host adapter refusing the signature, counts as unanswered too, and attachment, history and backup uploads stop at either instead of asking the signer again for the next server.
- Once the signer refuses or does not answer a condemned backup blob's delete, a backup pass backs off the rest of its due deletes without asking that signer again, keeping them for a later try even past their week of tries, and still recovers and writes the due backup, which a signer that declines deletes may sign (`#4141`).

### Changed

- A NIP-46 request timeout now reads `remote signer request timed out: external_signer_unanswered` in signer errors, so callers can recognize it (`#4141`).
