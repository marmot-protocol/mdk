### Added

- Opt-in v5 audit sessions record privacy-safe encrypted-media Blossom upload and download/acquisition outcomes (`attachment_upload_outcome` and `attachment_download_outcome`, `#4093`) with hashed `endpoint_ref`, closed-vocabulary stage/outcome/failure category, HTTP status class, coarse byte-size bucket, retry count, and millisecond duration, omitting all filenames, MIME types, keys, plaintext, tokens, and raw URLs. Update `internet-privacy/whitenoise-data`'s v5 audit receiver before shipping clients that emit these rows.
