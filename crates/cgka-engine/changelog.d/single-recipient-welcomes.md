### Changed

- Split every multi-invitee MLS `Welcome` into single-recipient `MLSMessage(Welcome)` payloads keyed by `KeyPackageRef` (`welcome_split::SplitWelcome`) across founding creates, invites, member recovery, device links, and sibling Welcomes, removing per-invitee `EncryptedGroupSecrets` growth while preserving unmodified receiver compatibility.
