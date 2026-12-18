### Added

- `decode_reference(reference, context)` decodes a Nostr reference token (`npub`, `nprofile`, `note`, `nevent` or
  `naddr`, bare or `nostr:`-wrapped, plus bare hex where the context admits it) into its typed target plus untrusted
  relay, author and kind hints, failing with bounded `Malformed` / `UnsupportedFamily` / `SecretRejected` reasons and
  no network I/O (mdk#2362).
