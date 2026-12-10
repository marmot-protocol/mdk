### Breaking changes

- Added `pub require_push_v2_only: bool` to the exhaustive `MarmotAppConfig` struct; struct literals must set it or use `..Default::default()` (`#4159`).
- Groups that require `0x8011`, use a post-quantum ciphersuite, or run under `require_push_v2_only` now reject inbound `marmot-push-v1` gossip and no longer publish v1 push records (`#4159`).
- Every leaf now advertises `0x8013` (`marmot.member.leaf-instance.v1`) and `0xf2e3` (`marmot.feature.push_notifications.v2`), so existing groups schedule one leaf-refresh SelfUpdate after upgrade and after each Welcome join (`#4159`).

### Added

- Added authenticated `0x647a` (`MLKEM768-X25519`) push server KEM configuration (`PushServerKemConfig`, `set_push_server_kem_public_key`, `push_server_kem_config`), v2 registration sharing (`upsert_and_share_push_registration_v2`), `MarmotAppConfig::require_push_v2_only`, full `marmot-push-v2` kind `447`/`448`/`449` gossip/announce/reshare/repair/removal, strict `446` trigger preference without mixing v1 and v2 chunks, coexistence fallback & automatic v1 retirement, `LeafNode.signature_key` rotation reconciliation, rollback-horizon tombstone reactivation/purge, ReInit continuity, and fail-closed `marmot-push-v1` anti-downgrade in `0x8011`, PQ ciphersuite, and `require_push_v2_only` groups (`#4159`, `marmot#460`).

### Changed

- A push registration share is now always a plain self-update; any announce it owes follows as its own message, built by the one announce path, which in groups still mixing `marmot-push-v1` and `marmot-push-v2` sends both a v2 and a v1 part and counts the announce as sent only once both publish (`#4159`).
