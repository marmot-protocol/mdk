### Breaking changes

- Appended `MarmotStatus::ExternalSignerUnanswered = 137` (`MARMOT_STATUS_EXTERNAL_SIGNER_UNANSWERED`): the registered signer did not answer a Blossom upload or delete authorization in time. The signer is still registered, so check it and retry later instead of asking the user to register it again. Handle it in switches over `MarmotStatus` (`#4141`).

### Fixed

- A Blossom upload whose signer does not answer the authorization now returns `MARMOT_STATUS_EXTERNAL_SIGNER_UNANSWERED`, when its NIP-46 request times out or after three minutes at most, instead of blocking forever or asking the signer again for the next server (`#4141`).
