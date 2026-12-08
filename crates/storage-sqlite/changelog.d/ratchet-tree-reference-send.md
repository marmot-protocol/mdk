### Breaking changes

- Added account-database schema migration `0247_ratchet_tree_reference_send` creating `cgka_outbound_ratchet_tree_blobs` and `cgka_ratchet_tree_invite_custody` (and persisting `FoundingCreate`, `Reference`, `MissingRequiredCapabilities`, and `BlobUploadFailed` variants in existing `app_invite_plans` text columns) (`#3516`).
