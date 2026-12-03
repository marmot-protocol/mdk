### Fixed

- `upload_media_with_client_token` and `upload_media_files_with_client_token` with `send = true` now reject an
  already-bound, rejected, or concurrently in-flight `client_token` before staging bytes or uploading to Blossom,
  preventing redundant Blossom uploads on retries that would otherwise fail post-upload admission.
