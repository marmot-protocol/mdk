### Added

- `MediaFileTransferControl::progress` tells what a file upload is doing (`MediaFileTransferPhase`), with bytes that
  start again at 0 for each attempt and the number of that attempt. A server that fails, a pause before servers are
  asked again and a deployment mirror no longer look like a stalled upload; `processed_bytes` is unchanged (`#5256`).
