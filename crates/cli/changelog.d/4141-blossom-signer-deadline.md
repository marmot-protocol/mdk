### Added

- JSON error code `external_signer_unanswered`, with the account id: the account's registered signer did not answer a Blossom upload or delete authorization in time (its three-minute limit passed, or its NIP-46 request timed out), so check the signer and retry the command instead of registering it again. Uploads that waited forever on such a signer now end with it (`#4141`).
