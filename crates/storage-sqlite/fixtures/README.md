# Storage-format compatibility fixtures

`storage-v1-v0.9.12.bin` is an encrypted SQLCipher account database written by
the exact `v0.9.12` source tag (`3fc4eb83974eb64ecb298856b0db70cc3055af57`),
before migration 47 existed.

The fixture contains one synthetic current-profile group and one sent
`OutboundWelcome` whose raw transport payload is 16,727 bytes. The old writer
therefore exercises both layers of the legacy JSON number-array encoding. It
contains no production identifiers, keys, messages, or endpoints.

- Test-only SQLCipher key: `mdk storage v1 fixture key`
- SHA-256: `ece0b6e2648937f8fb06dd3c1c1f670fb4d99418bd524d1e33169c197ae71b86`
- Writer: [`write-v0.9.12-fixture.rs.txt`](write-v0.9.12-fixture.rs.txt),
  compiled and run from the exact tag. It uses only
  `SqliteAccountStorage::open_encrypted`, `GroupStorage::put_group`, and
  `MessageStorage::put_message`.

The compatibility test copies this immutable fixture to a private temporary
path before opening it. Never update this file with the current writer; add a
new version-named fixture for a later compatibility boundary.

## `account-v0.10.4.sql`

A complete account database written by the v0.10.4 app runtime, from the exact
`v0.10.4` source tag (`fcc85edd8dbd07c8293c899ee52230f72c54c897`), one release
before migrations 0090-0098. It is rendered as SQL text so review can see that
it holds only synthetic data.

- Writer: [`write-v0.10.4-fixture.rs.txt`](write-v0.10.4-fixture.rs.txt), run
  as an in-crate `marmot-app` test at the tag. Four freshly generated accounts
  talk through a local relay on `ws://127.0.0.1:47104`; this file is account
  `bob`: three groups with messages from three members, one group whose route
  its admin rotated (a retained prior route without a switch time), and a
  persisted transport cursor. The writer exported the database with
  `sqlcipher_export` and `sqlite3 <db> .dump` rendered it. Reloading the SQL
  reproduces the same `sqlite_master` rows and table contents.
- Keys and identities: every key, MLS secret and account identity is synthetic,
  created for this run. No production identifiers or endpoints.
- SHA-256: `50231ecaf048b40122673d7d2de6c41aedd5ae671eb202dd2ad4c1202939c39e`

`migrations/upgrade_v0_10_4_tests.rs` loads it into an encrypted file under a
test-only key and opens it through `SqliteAccountStorage::open_encrypted`. It
checks the migration ledger, schema parity with a fresh database, preserved
rows and cursor, empty recovery and notice state, the one-time retained-route
stamp, and that the v0.10.4 migration set refuses the upgraded file. Never
regenerate this file with a later writer; add a new version-named fixture.

## `account-v0.14.0.sql`

- Source release tag: `v0.14.0` (`3fb4b4759ac676b0c21c4c3527074866c9fa4c89`)
- Highest schema migration recorded in `cgka_schema_migrations`: `0116_attachment_keep_media` (`116` rows)
- Key used for the encrypted write pass before `sqlcipher_export`: `SqlCipherKey::raw([0x14; 32])`
- Synthetic contents (zero secrets, zero PII, zero retired-relay hostnames):
  - One protocol group (`1414...`), ingress dedup & processed transport id markers
  - Account projection (`v014-account`), pinned `chat_list_rows`, timeline message (`kind = 9`), inline composer draft (`message_drafts` + `message_draft_attachments`), and pending `local_message_submissions` row
  - Media store catalog rows (`media_files`, `avatar_file_refs`, `avatar_assets`, `attachment_keep_media = OneYear`) written through `MediaStore::publish` + `AvatarPublication`
  - Pre-Gen-2 delivery loss, epoch backfill intent, and stall evidence rows
- Writer generator provenance: `write-v0.14.0-fixture.rs.txt`
- SHA-256: `b5965c186a7058924b6ea3c542f1b3fbe109bb8bda4bcb8130b5454483fb9bf4`

## `account-v0.17.0.sql`

- Source release tag: `v0.17.0` (`4df811aea99269b437a6023be9446a5141e93cbe`)
- Highest schema migration recorded in `cgka_schema_migrations`: `0207_commit_refusals` (`182` rows, accounting for historical version gaps `154..=159` and `181..=199`)
- Key used for the encrypted write pass before `sqlcipher_export`: `SqlCipherKey::raw([0x17; 32])`
- Synthetic contents (zero secrets, zero PII, zero retired-relay hostnames):
  - Protocol group (`1717...`) with `committed_rosters`, dedup/transport markers, account projection (`v017-account`), and chat list rows
  - Pre-`0208` timeline `kind = 1111` NIP-22 comment (`["k", "1"]`, `["e", root_msg_hex]`) whose `reply_to_message_id_hex` starts `NULL` and is repaired by migration `0208` on upgrade
  - Trusted `device_groups` row (`2727...`), active `small_state` (`pin`, `mute`, broadcast cursor), and full backup state (`backup_recovery_key`, `backup_schedule`, `backup_runs`, `backup_condemned_blobs`, `backup_restore_catalog`)
  - Gen-2 coverage ledger (`account_recovery_coverage`, `account_recovery_coverage_goals`), `account_recovery_units`, epoch backfill/stall evidence, pre-`0209` inline draft, pending `local_message_submissions`, and `MediaStore` avatar cache + `attachment_keep_media = SixMonths`
- Writer generator provenance: `write-v0.17.0-fixture.rs.txt`
- SHA-256: `c9d44314e1305af74818eef1702ba7d8f9a4244c21a78a577d7019748f79ec3f`

## `account-v0.19.0.sql`

- Source release tag: `v0.19.0` (`3fce95465cdea1edc8456dbd1c6691d1c8dc1f2e`)
- Highest schema migration recorded in `cgka_schema_migrations`: `0218_retired_agent_text_streams` (`193` rows)
- Key used for the encrypted write pass before `sqlcipher_export`: `SqlCipherKey::raw([0x19; 32])`
- Synthetic contents (zero secrets, zero PII, zero retired-relay hostnames):
  - Protocol group (`1919...`), account projection (`v019-account`), chat list, typed and untyped `kind = 1111` comments, `small_state`, backups, and `MediaStore` avatar cache (`attachment_keep_media = ThirtyDays`)
  - File-backed draft attachment (`0209`) staged through `MediaStore::stage` + `MessageDraftAttachmentStage` and pending `local_message_submissions` row (exercising `0226`)
  - Both trusted (`2929...`) and mixed-case untrusted (`AbCdAbCd...`) `device_groups` rows (exercising `0228_canonicalize_group_id_hex`)
  - Gen-2 coverage/units across Inbox, registered group route (`cgka_transport_group_routes`), and an unregistered leaked group route plus an active `account_recovery_epoch_gap_retries` (`0213`) obligation/retry state (exercising `0232_epoch_gap_gen3`, `0233_drop_gen2_recovery_tables` including leaked group-route cleanup, and `0235_openmls_write_epoch`)
- Writer generator provenance: `write-v0.19.0-fixture.rs.txt`
- SHA-256: `e1b32ce854e9a76409a7679caa1fad91799b341e1b1b4511abc08dc9c1622e60`
