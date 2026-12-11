### Fixed

- When a group commit lands while an upload is on the network and is visible when it finishes, `upload_media`, `upload_media_files` and their client-token forms encrypt the staged bodies again at the current epoch and upload them again, up to twice, before replying instead of failing with `MediaReferenceStaleEpoch` (`#2158`). `MediaReferenceStaleEpoch` still applies if the group keeps moving through both re-uploads or if admission applies a commit the upload did not see (`#4140`). When a ReInit replaced the group mid-upload and this device has joined the successor, the upload is encrypted again for the successor at its current epoch, and the returned references and a sent message belong to the successor (`#4194`).
- A file upload that returns an error no longer cancels its `MediaFileTransferControlFfi`; dropping an upload in flight (such as worker shutdown) still cancels it and returns `TransportClosed` (`#2158`).

### Changed

- Byte uploads (`upload_media` and its client-token form) allow up to 48 minutes for the outer worker-response wait so epoch-change re-uploads fit within the deadline (`#2158`).
