### Added

- `MediaFileTransferControlFfi.progress()` returns `MediaFileTransferProgressFfi`: the phase of a file upload
  (`Preparing`, `Encrypting`, `Uploading`, `Retrying`, `Mirroring` or `Finishing`), its bytes, which start again at 0
  for each attempt, and the attempt's number. `processedBytes()` is unchanged (`#5256`).
