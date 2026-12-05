### Changed

- Every outbound Welcome delivery (founding creates, group invites, member recovery, device links, and sibling Welcomes) now carries only its target recipient's `EncryptedGroupSecrets` entry rather than the full multi-invitee list, shrinking multi-recipient Welcome payloads and keeping co-device deliveries distinct while staying wire-compatible with existing receivers.
