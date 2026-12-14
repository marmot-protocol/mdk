### Fixed

- An upload whose group moves to another epoch or branch while its bodies are on the network is no longer lost after its last byte (`#2158`). The runtime encrypts the staged bodies again at the current epoch, uploads them again under the same server rules and rebinds their staging, up to twice, before replying or sending. `MediaReferenceStaleEpoch` still comes back if the group keeps moving through both re-uploads, if it moves after the upload finishes, or if admission applies a commit still held in convergence (`#4140`). When a ReInit replaced the group mid-upload and this device has joined the successor, the bodies are encrypted again for the successor at its current epoch, and the references, the staging and a `send = true` message move to the successor (`#4194`).
- A failed upload or re-upload no longer marks the host's transfer control cancelled; only a dropped upload (such as worker teardown) does (`#2158`).
- A staged file body now starts streaming only after Blossom resolves the host and signs the request, avoiding blocking-pool self-deadlock with a host signer (`#2158`).

### Changed

- Byte uploads (`upload_media` and its client-token form) extend their outer worker-response wait to cover up to two re-uploads (48 minutes) instead of timing out after a single 16-minute window (`#2158`).
