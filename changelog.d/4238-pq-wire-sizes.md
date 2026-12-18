### Breaking changes

- `cgka_engine::wire_format::application_message_len` (re-exported as `cgka_engine::application_message_len` and `marmot_session::application_message_len`) takes the group's ciphersuite first, so a post-quantum group's ML-DSA-44 signature is counted (#4238).
- `cgka_traits::group_recovery::MAX_GROUP_RECOVERY_KEY_PACKAGE_BYTES` is 32 KiB (was 16 KiB): a post-quantum KeyPackage from a device in an account's device group is 16,404 bytes. A peer on an older release still refuses a recovery grant that carries one (#4238).

### Added

- `transport_nostr_peeler::pq_welcome_event_len`: the exact kind 1059 JSON length of a kind 442 post-quantum Welcome for a given MLS Welcome length and ratchet-tree reference (#4238).
- `tests/fixtures/pq_wire_sizes.json` in `marmot-app` records measured `0x0020` KeyPackage, Commit, Welcome and kind 448 sizes at 2 to 256 members. `cgka-engine`'s `group_lifecycle` bench gains `0x0020` cases under `--features pq-ciphersuites-experimental` (#4238).

### Fixed

- **Post-quantum invites are batched to fit relays on the first try**: the invite planner sized Commits and Welcomes with classical constants, several times too small for `0x0020`, so a batch could be refused for size and split again. It now uses estimates measured for post-quantum groups (#4238).
- **Post-quantum push token lists fit the 64 KiB push budget**: kind 448 and 449 lists in a post-quantum group were split as if the group message carried a 64-byte signature, so a full list could exceed 64 KiB (#4238).
