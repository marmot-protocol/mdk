### Changed

- A new chat on a post-quantum ciphersuite is no longer pinned to `{0x8009}` for push v1, which it cannot use, so it requires `0x8011` when every founding member carries it; the automatic upgrade to a post-quantum suite also requires `0x8011` once every member carries it (#4235).
