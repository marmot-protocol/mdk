---
title: "Storage Format v2"
created: 2026-08-13
updated: 2026-12-25
tags: [marmot, storage, sqlite, migration, encoding]
status: current
---

# Storage Format v2

This document owns MDK's local SQLCipher storage-format contract. It is not a
Marmot wire format and does not constrain other Marmot implementations. The
canonical protocol specifies which state must be reproducible; this document
specifies how `storage-sqlite` currently persists that state.

## Released transport receipts

Schema migration `0060_released_transport_receipts` adds a bounded, account-local
release journal. The engine calls `MessageStorage::release_message_for_replay`
when resource policy releases retained raw transport bytes. A backend without
host receipt bookkeeping may use the trait's delete-only default. A backend
that advertises possession or suppresses delivery must atomically revoke those
receipts or persist the evidence needed to revoke them after restart.

The app's receipt stores are advisory transport indexes used for duplicate checks
and bounded reconciliation queries. Engine row absence alone cannot replace
their possession answer: older databases did not backfill every accepted wrapper
into the engine's transport markers. The journal records explicit releases while
preserving these existing query paths; deriving every receipt from engine state
would also need a migration-compatible mapping for historical transport ids.

For app-owned databases, SQLCipher atomically deletes the raw row, removes its
reconciliation inventory and persisted seen entry, and records the id and owning group in
`cgka_released_transport_receipts`. Ordinary message deletion does not create
replay work. The journal retains no payload or secret, cascades when the group
is deleted, and refuses a new release before deleting bytes when 8,192 pending
entries already exist. It never evicts outstanding replay evidence to admit a
new journal entry. App ownership means a durable `account_state` row, established
by MarmotApp before engine hydration. The check shares the release transaction
and does not require an existing receipt: the app may hold only an unsaved
in-memory seen entry. A standalone SQLite engine database without app ownership
uses ordinary deletion and accumulates no journal or app backfill work, so the
journal bound is not a lifetime limit on standalone engine releases. If an
app-owned journal fills, the release error aborts that group's current deferred
sweep, including retries of unrelated rows. Recovery resumes after the app
consumes the journal; retaining the raw bytes and replay evidence takes priority
over progress while the journal is full.

`AppClient::transport_receipts` is the account-owned synchronization boundary.
Its `SynchronizedTransportReceipts` view requires an exclusive client borrow and
owns access to duplicate membership, reconciliation inventory, and pending seen
checkpoint entries. The raw membership index exposes no production lookup API.
The SDK drain passes the same view from its duplicate check into engine admission,
so no intervening engine step or second pre-ingest journal query is needed.
Direct ingestion creates its own view; post-ingest access synchronizes again
because that engine step may have released more input. Account open restores
pending backfill intents through this boundary, including when the journal is
empty. Low-level storage reads and other read-only app APIs retain their existing
behavior; this view is for the owning account client, not concurrent observers.

The app consumes release evidence on account open, before receipt checkpoints,
reconciliation and duplicate shortcuts, after engine ingest, and when observing
engine effects. The empty-journal path remains a bounded existence query, without
rebuilding the seen ring/index or loading all backfill intents. Consumption
again removes both durable receipts (including an intervening stale checkpoint),
arms the existing durable group backfill intent, and acknowledges the journal
in one transaction. Migration `0215_released_receipt_stall_evidence` added `stall_evidence` for
`release_message_for_replay_without_stall_evidence` (historically used for
deferred rows predating this copy's Welcome): consuming such a journal entry
retires its receipts without arming a backfill unless no recovery inventory row
placed it. Today, budget-expired deferred-peel evictions (retry-budget and
residence-budget) simply delete the row from `cgka_messages` without journaling
a replay release, retiring `seen_events`, deleting reconciliation inventory, or
uncovering coverage. Leaving coverage and inventory intact closes the immediate
bounce-back loop, and keeping the `seen_events` entry suppresses ordinary-sweep
re-staging while the event remains within the bounded 16,384-entry seen ring. An id released again
before consumption counts if either release did, at that release's epoch. The caller
then clears its in-memory seen ring/index synchronously, before any await or
fallible operation. Process death before
consumption leaves the journal; death after acknowledgment leaves clean disk
receipts and durable backfill. Neither case relies on delivery of the engine's
in-memory `TransportObjectResourceRefused` event. Completing an older backfill
must retain durable intents for groups rearmed into pending or queued work,
including a new release at the same epoch. The next execution owns their cleanup;
otherwise an old completion can erase the restart recovery edge before that
execution starts. Exact-ID replay still passes through the ordinary authentication
and engine deduplication paths.

This prevents future release/receipt mismatches. It cannot reconstruct releases
that happened before this journal existed; bounded repair of historical receipt
claims is tracked in [#1724](https://github.com/marmot-protocol/mdk/issues/1724).
Missing historical wrapper markers alone do not prove a release, so migration
0060 does not clear existing receipt history indiscriminately.

## Versioning model

There is no database-wide `format_version` independent of schema migrations.
That value would be ambiguous while rows and opaque artifacts intentionally
coexist at different versions.

- `cgka_schema_migrations` is the database compatibility gate. Every writer
  change that an older binary cannot safely read lands with a numbered
  migration. `reject_unknown_future_migrations` makes an older binary refuse
  the database before it reads or writes application tables.
- Every independently decoded opaque artifact has its own version. A binary
  envelope starts with an artifact-specific magic value and a fixed-width
  network-order version. Untagged legacy JSON is recognized only at the
  artifact's documented v1 fallback boundary.
- Readers accept supported old versions. Writers emit only the newest version.
  Unsupported or malformed versions fail closed; readers never guess from a
  partially decoded value.
- Golden byte fixtures pin each binary artifact. Schema migration tests pin
  old-row reads and downgrade refusal.

## Pending publication references

Schema 0175 stores the account-device pending-reference high-water in
`cgka_pending_ref_watermark.high_water`, an eight-byte big-endian unsigned value.
Saving a fanout or group evolution raises it in the same transaction as the artifact.
Deletion and group snapshot restoration do not lower it. Engine construction reserves
this bound before any group hydrates or stages new work, without decoding artifact rows.

The migration seeds the bound from legacy artifacts once. If an existing artifact cannot
be decoded, migration fails: its historical handle cannot safely be guessed. After the
bound exists, a malformed artifact can quarantine its group without blocking unrelated
groups. Missing or malformed watermark metadata remains an account-wide failure; allocation
at `u64::MAX` fails before staging rather than wrapping.

Migration 0175 also gates origin-bearing Welcome variant 13. As with other numbered
migrations, this is an open-time compatibility check, not fencing of an older writer
that already holds an open connection.

## Binary grammar

MDK-local binary artifacts reuse the Marmot binary grammar for consistency:

- fields appear in the documented order;
- fixed-width integers use network byte order;
- variable byte strings use the shortest canonical QUIC-varint byte-length
  prefix;
- list fields are one QUIC-length-prefixed byte vector containing concatenated
  item encodings;
- option fields use a one-byte discriminator (`0` absent, `1` present);
- decoders reject non-minimal length prefixes, unknown discriminants, truncated
  values, invalid UTF-8 for string fields, and trailing bytes.

Using the same grammar is an MDK implementation convention. It does not make
these storage artifacts Marmot protocol values.

## `cgka_messages` authority model

Migration `0047_normalized_message_records` supports two row formats:

| Column | Format 1 | Format 2 |
| --- | --- | --- |
| `id`, `group_id`, `epoch`, `state` | indexed copy; legacy `record` remains the decoded authority | authoritative |
| `storage_format` | `1` | `2` |
| `record` | complete JSON `MessageRecord` | `NULL` |
| `payload` | `NULL` | exact `MessageRecord.payload` bytes |
| `deferred_peel` | `NULL`; represented inside `record` | optional JSON `DeferredPeelLifecycle` metadata |

Migration 47 preserves existing rows as format 1, so account open does not
decode or promote each legacy payload. It does, however, rebuild
`cgka_messages` with a one-time physical row copy inside the migration
transaction. That I/O, exclusive-write duration, WAL growth, and temporary
free-space requirement scale with message history. Current writes are format
2. Updating a legacy row promotes it atomically; updating a format-2 state
changes only the scalar `state` and, when leaving `PeelDeferred`, clears
`deferred_peel`. It does not read, decode, copy, or rewrite `payload`.

### Derived OpenMLS content columns

Migration `0111_message_openmls_content` adds two columns that `put_message`
derives from `payload` on every write (mdk#2330):

| Column | Meaning |
| --- | --- |
| `openmls_content` | `1` commit, `2` proposal, `3` application: the content type of the framed public or private MLS message the payload carries. `0`: the payload carries no OpenMLS wire message. `4`: unclassified (undecodable payload, other MLS bodies, an epoch beyond SQLite `INTEGER`). `-1`: not derived yet. |
| `openmls_epoch` | That message's MLS epoch, for classes `1`–`3`; otherwise `NULL`. |

They are a derived index, never an authority. `list_openmls_messages_in_states`
uses them to leave out rows its `OpenMlsContentFilter` excludes (delivered
applications at or below a convergence pass's witness floor, everything but
commits for the deferred-peel fingerprint, everything but one epoch's
applications), reading row ids from the covering
`(group_id, state, openmls_content, openmls_epoch)` index. Classes `-1` and `4`
are always returned, and the engine re-classifies every returned row from its
payload, so a derivation gap costs reads, not correctness.
The `CommitsAndProposalsBetween` filter, which a failed convergence pass reads
on every load (mdk#2684), seeks classes `1` and `2` by an `openmls_epoch`
range in the same index, so neither applications nor commits outside the
range cost reads.

Existing rows take `-1` without a table rewrite. The bounded promotion sweep
(`promote_legacy_message_rows`) now also derives those rows, writing only the
two columns; until it reaches a row, listings return it as before. Rows older
than a pass's rewind horizon are not listed by pass seeding at all, so a
not-yet-derived history stops costing a pass once a few commits have aged it
out.

The retained legacy `record` column is a compatibility read path, not an
ongoing second authority. The storage primitive accepts a caller-selected
limit of at most 256 rows in one atomic, idempotent batch and reports only
aggregate progress. The production host deliberately selects 32 rows and,
after account readiness, runs one transaction per account worker turn until
the sweep completes (mdk#2923 step B). Each batch is its own short
transaction that releases the write lock, and the worker serves commands,
inbound delivery, convergence and its passes before the next batch.
Removing format-1 reads requires a later migration and release decision.
Reclaiming freed SQLCipher pages is an explicit maintenance operation; opening
an account never runs `VACUUM` implicitly.

## Processed transport identities

Migration `0058_processed_transport_ids` separates exact-wrapper replay
evidence from the bounded `cgka_ingress_dedup` exceptional-input cache. An id
enters `cgka_processed_transport_ids` only after a group wrapper peels and its
content is durably admitted. The content row and processed transport id are one
transaction when first admitted, so ingest cannot report a marker-write error
after committing only the canonical row.

Processed transport ids are retained for the lifetime of their owning protocol
group and cascade when that group is deleted. They are not subject to the
4,096-row account-device FIFO used for malformed or otherwise unassociated
terminal ingress. This keeps exact retained-history replay restart-safe without
letting attacker-controlled, unpeelable wrapper ids create unbounded durable
state.

## `StoredMessagePayload` v2

New `MessageRecord.payload` values use this envelope:

```text
opaque magic[5] = "MDKMP";
uint16 version = 2;
uint8 variant;
PayloadVariant body;
```

Variant values are stable:

| Value | Body |
| --- | --- |
| `0` | one `TransportMessage`, `RawTransport` |
| `1` | one `TransportMessage`, `OutboundWelcome` |
| `2` | one `TransportMessage`, `OpenMlsWire` |
| `3` | exact `TransportMessage`, OpenMLS `TransportMessage`, optional own-commit stamp, optional own-application stamp |
| `4` | one `TransportMessage`, required own-commit stamp |
| `5` | one `TransportMessage`, origin commit id, `StagedInviteWelcome` |
| `6` | one `TransportMessage`, `KeyPackageRef`, `OutboundWelcome` |
| `7` | one `TransportMessage`, origin commit id, `KeyPackageRef`, `StagedInviteWelcome` |
| `8` | one `TransportMessage`, optional `KeyPackageRef`, required delivery deadline, `OutboundWelcome` |
| `9` | one `TransportMessage`, origin commit id, optional `KeyPackageRef`, required delivery deadline, `StagedInviteWelcome` |
| `10` | encoded sibling Welcome, origin commit id, `KeyPackageRef`, delivery deadline, `StagedSiblingWelcome` |
| `11` | encoded sibling Welcome, `KeyPackageRef`, delivery deadline, optional carrier id; legacy unproven origin |
| `12` | variant 11 fields followed by explicit sibling origin: `1` canonical founding, or `2` confirmed Commit plus id |
| `13` | one `TransportMessage`, origin commit id, optional `KeyPackageRef`, optional delivery deadline, `OutboundWelcome` |

A Welcome keeps the `KeyPackageRef` of the KeyPackage it answers, so a
device can find a Welcome by its KeyPackage after losing the Welcome's id
(mdk#2628 item 3.3b). Originless, deadline-free outbound Welcomes retain `1`
or `6`; staged Welcomes without a deadline retain `5` or `7`. A deadline adds
`8` or `9`. Promotion of an existing-group Welcome preserves its confirmed
origin using `13`, even without a ref or deadline. Founding and historical
originless Welcomes retain their previous bytes and handling; missing origins
are not inferred. Ids, refs and encoded sibling Welcomes are length-prefixed;
deadlines are unsigned 64-bit timestamps. Optional fields use the binary grammar above.

A stored `TransportMessage` contains, in order:

```text
opaque id<V>;
opaque payload<V>;
uint64 timestamp;
MessageId causal_dependencies<V>;
opaque source_utf8<V>;
uint8 envelope_variant; // 0 group message, 1 welcome
opaque envelope_id<V>;  // transport group id or recipient id
```

Each `MessageId` inside `causal_dependencies` is itself a length-prefixed opaque
value. An own-commit stamp contains the length-prefixed committer id, a one-byte
priority (`0` privileged, `1` ordinary), a vector of length-prefixed UTF-8
proposal references, optional checkpoint id, and optional resulting epoch
authenticator. An own-application stamp contains the sender id and source epoch
authenticator.

Each field is limited to at most `2^30` bytes and each decoded list to at most
`2^20` items. These are defensive local resource bounds, not protocol limits.

The decoder falls back from a missing `MDKMP` magic to the previous tagged JSON
envelope and then the oldest bare-`TransportMessage` JSON shape. A value that
starts with `MDKMP` never falls back after a binary decoding failure.

## Snapshot v2 and v3

Retained-anchor snapshots no longer copy the message ledger or queued outbound
work. Their 32-invitee capture cost measured roughly 1.23 ms. Full rollback
snapshots still include the live message ledger and measured roughly 11.0 ms,
so that path justified a binary format.

Snapshot and group-state checkpoint envelopes start with `MDKS` and
network-order `uint16` version `2` (legacy read) or `3` (current writer, gated
by migration `0264`). A full rollback snapshot then contains length-delimited
group bytes (`serde_json` in v2; `MDKGR` v1 binary in v3), normalized message
rows, queued outbound rows, a retired member-capability list (written empty
since migration 0121, skipped on read), optional convergence-policy and
validation bytes, and raw OpenMLS key/value rows. A state-scoped snapshot
intentionally marks the message and queue fields absent, so restoring it leaves
the live message ledger, pending application events, and outbound queue
untouched. A branch-addressed checkpoint is also canonical-state-only and
additionally omits convergence policy. Message ids, group ids, payloads, group
member credentials, and OpenMLS fields remain raw bytes rather than JSON number
arrays. The exact encoded length is computed before allocating the zeroizing
output buffer; the encoder cannot grow it. Temporary list bodies that can
contain secret material also use zeroizing ownership.

Every rewind onto a retained anchor, from temporary replay and branch probes to
the historical apply of a reorg, goes through
`StorageProvider::rollback_group_state_keeping_live_records`, which leaves the
live message ledger, pending application events, and outbound queue as they
are even when the anchor predates state-scoped capture and contains full
message and queue images. SQLite restores canonical state only, so the rewind
costs the same however much history the group stores (mdk#2330). Backends
without a state-only restore inherit a default that rolls back, then deletes
the rows the image brought back and writes the live ones back. This keeps
legacy anchors readable without letting a rewind lose a pending application
event or restore a row or queued intent removed after the anchor was captured.

A blob without `MDKS` is decoded as the corresponding unversioned JSON v1
snapshot or checkpoint. A blob with `MDKS` never falls back following a v2 or
v3 error. Full snapshots, state-scoped snapshots, and branch-addressed
checkpoints use the envelope. Decoders preserve the scope distinction:
checkpoints reject rollback-only message, queue, or convergence-policy fields
rather than silently accepting a full snapshot as canonical-state-only.

## Binary group, transport fanout, and PQ rewrap envelopes (migration 0264)

Migration `0264_binary_group_fanout_records` gates the new binary envelopes and
adds the indexed `cgka_outbound_fanout_pending_welcomes` child table (backfilled
once from existing `cgka_outbound_fanout` rows). Existing JSON rows remain
readable on upgrade with zero rewrite, while builds capped at schema 263 refuse
databases opened by this writer through `reject_unknown_future_migrations`.

- **`MDKGR` v1 (`b"MDKGR\0\x01"`, `cgka_groups.record` and `MDKS` v3 snapshots):**
  Binary encoding of `Group` using the grammar above (QUIC varint lengths,
  network-order integers, 1-byte option discriminants, raw length-delimited
  member credentials and tombstones) in zeroizing `SensitiveBytes` buffers.
  Legacy rows without `b"MDKGR"` decode as JSON; `b"MDKGR"` blobs fail closed
  on unknown versions, bad discriminants, oversized counts/fields, or trailing
  bytes.
- **`MDKTF` v1 (`b"MDKTF\0\x01"`, `cgka_transport_fanout.record`):** Binary
  encoding of `DurableTransportFanout` storing `exact_message.payload` and
  `pow_message` as raw length-delimited bytes. Legacy rows without `b"MDKTF"`
  decode as JSON; `b"MDKTF"` blobs fail closed. Once a Welcome fanout is
  genuinely terminal (all targets `Accepted` or `PolicyProhibited`,
  `accepted >= required_acks.max(1)`, `cgka_messages` row is format-2
  `MessageState::Processed` `OutboundWelcome`, and no `cgka_outbound_fanout`
  row still references it in `pending_post_confirmation_welcomes`), writers
  atomically compact `exact_message.payload` to empty and `pow_message` to
  `None` while preserving delivery metadata until retention expiry, and strip
  dead `rewrap_material` from the settled `cgka_messages` row.
- **`MDKPQRW` v1 (`b"MDKPQRW\0\x01"`, `PqWelcomeRewrapMaterial` inside
  `StoredMessagePayload::{OutboundWelcome, StagedInviteWelcome}.rewrap_material`):**
  Binary encoding storing `mls_welcome` and PQ wrap key material as raw bytes
  instead of JSON decimal arrays, with transparent legacy JSON fallback and
  fail-closed validation on `b"MDKPQRW"` headers.

## Decision evidence

Measured on 2026-08-13 in the release profile on the same local machine and
Criterion harness used to identify the original regression:

| Measurement | Current result |
| --- | --- |
| `create_group/32 invitees` | 15.62–15.73 ms; the pre-v2 current-head baseline was about 28.09 ms |
| retained-anchor capture, empty group | 177–185 us |
| retained-anchor capture, 32 invitees | 1.23–1.29 ms |
| full rollback snapshot, 32 invitees, JSON | 10.95–11.03 ms |
| full rollback snapshot, 32 invitees, v2 | 3.62–4.40 ms |
| representative 16,727-byte Welcome, JSON payload envelope | 67,254 bytes |
| representative 16,727-byte Welcome, explicit MDK v2 envelope | 16,821 bytes |
| MDK v2 encode / decode | about 686 ns / 335 ns |
| JSON encode / decode | about 40.4 us / 114.4 us |

A Postcard 1.1.3 spike produced 16,810 bytes and encoded in about 6.42 us, but
could not deserialize the existing internally tagged `StoredMessagePayload`
Serde shape (`WontImplement`). Supporting it would therefore require a second
Postcard-specific DTO/schema in addition to the explicit compatibility
contract. The explicit MDK format is smaller than JSON, faster than both tested
encoders, already decodes the production type, and has stable golden bytes, so
Postcard is not adopted.

The group-state-only retained-anchor capture is roughly 1.25 ms at the
32-invitee fixture and the headline create benchmark is below the 20 ms target.
Snapshot v2 is justified by the separately measured full rollback path, not by
the obsolete pre-#1406 claim that retained anchors still contain messages.

## Operational policy

- Upgrade is automatic through numbered transactional migrations. 0.9.12 is
  the oldest version that must upgrade directly; the compatibility fixture
  below pins its database.
- Downgrade across migration 47 is unsupported: an older binary refuses the
  newer migration before reading account data. Current callers receive the
  typed `StorageError::UnsupportedSchemaVersion { found, latest_supported }`;
  the remedies are to re-upgrade or restore a pre-upgrade database/export.
- Migration 47 changes table shape atomically through a one-time physical copy
  proportional to message-history size. It performs no per-row payload decode
  or format-2 promotion. Account readiness therefore pays table-copy I/O, but
  not history-wide JSON decoding.
- After readiness, `marmot-app` runs one 32-row promotion transaction per
  account worker turn, behind the worker's commands, inbound delivery,
  convergence and passes, until the sweep completes (mdk#2923 step B). It
  emits aggregate counts and duration only. Transient contention retries 15 s
  later; a durable decode failure halts the optional sweep until restart
  while legacy reads remain available. Each transaction is idempotent, and crash-kill tests prove a
  partially executed batch rolls back and converges on retry.
- `VACUUM` is opt-in maintenance on an already keyed connection and is never
  part of automatic session open.

### Compatibility fixture and matrix

`crates/storage-sqlite/fixtures/storage-v1-v0.9.12.bin` is an immutable,
encrypted database generated by the exact `v0.9.12` source tag. Its retained
writer source and SHA-256 digest make the provenance auditable. The storage
tests cover:

| Boundary | Evidence |
| --- | --- |
| v1 database to current binary | Exact old-writer fixture upgrades once; group and Welcome reads are unchanged before and after explicit promotion |
| current database to current runner capped at migration 46 | Typed refusal occurs before application-table access; migration rows remain unchanged |
| process killed during migration 47 | Transaction rolls back the table replacement; reopen migrates once and preserves every row |
| process killed during promotion | The complete batch rolls back; reopen and retry converge without duplicate or lost rows |
| v1/v2/v3 snapshot and checkpoint blobs | Legacy JSON restore tests plus pinned v2 and v3 golden-byte/round-trip tests preserve scope and semantics |
| schema 264 binary records to schema-263 runner | Typed `UnsupportedSchemaVersion` refusal occurs before application-table access; `MDKGR` rows and migration ledger remain unchanged |

Run the complete compatibility suite with `cargo test -p storage-sqlite`.

### Measured upgrade envelope

`just bench-storage-upgrade` builds a file-backed schema-46 SQLCipher database
of representative Welcome-heavy legacy records, then measures migration 47,
32-row promotion batches, reopen, and explicit `VACUUM`. Override the default
with `MDK_STORAGE_OPS_ROWS=<count>`. The test prints one stable `MDK_BENCH`
record suitable for release evidence.

Measurements on 2026-08-14 on an Apple M4 Max release build were:

| Legacy rows | Starting footprint | Migration | Peak footprint | Promotion work | Max 32-row batch | Reopen | Explicit `VACUUM` | Final footprint |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 94.1 MB | 1.69 s | 376.1 MB (4.00x) | 1.62 s / 16 batches | 136 ms | 90 ms | 411 ms | 32.4 MB |
| 2,048 | 376.0 MB | 8.03 s | 1.508 GB (4.01x) | 8.28 s / 64 batches | 342 ms | 97 ms | 1.53 s | 128.0 MB |

The timings are characterization, not a cross-machine guarantee. The stable
disk result is the more important operational bound: these fixtures required
about 3.01 times the starting database footprint as *additional* temporary
space. For the migration-47 release, preflight at least 3.25 times the account
database size as free space (4.25 times total capacity including the existing
database), recommend a pre-upgrade backup/export, and remeasure if the schema,
SQLCipher journal settings, or legacy record mix changes materially.

Promotion work is deliberately spread across steady-state ticks: 2,048 legacy
rows require 64 ticks, or about 16 minutes while the account remains usable.
The benchmark executes those batches continuously only to measure their total
database work and worst observed transaction duration. Page reclamation is not
required for correctness and remains a separately scheduled maintenance choice.

## SQLCipher key presentation and KDF work factor (decision record, mdk#1791)

Decision (2026-10-22): accept raw-key presentation for app-owned databases.
This supersedes the 2026-08-14 decision in mdk#1439 to retain passphrase
presentation. The HKDF derivation in `crates/marmot-app/src/sqlcipher.rs`
continues to produce the same 32 bytes from the account secret and stable
per-database `.salt` sidecar. External-signer accounts use their device-local
database secret from `SecretStore` and follow the same migration.

`SqlCipherKey::raw([u8; 32])` presents those bytes as `x'<64 hex digits>'`.
`SqlCipherKey::new` remains the passphrase constructor and rejects raw-key
syntax; user passphrases must not bypass stretching through that constructor.
Key buffers and their rendered forms remain zeroizing and debug-redacted.
The old app format used the 64-character HKDF hex string as a passphrase,
which made SQLCipher apply PBKDF2-HMAC-SHA512 with 256,000 iterations on open.
Raw presentation removes that passphrase-stretching step for the app's
high-entropy key, rather than lowering the work factor for passphrases.

### One-time rewrite and crash recovery

Existing passphrase-keyed session and encrypted cache databases require a
one-time `PRAGMA rekey` page rewrite. This is a key-format migration, separate
from numbered SQL schema migrations. Allow for rewrite I/O and temporary disk
usage; steady-state open timings do not characterize migration cost.

Before rekey, durably write `<db>.raw-key-migrating` with exactly
`raw-key-v1\n`. Recovery probes raw first, then the salted HKDF hex passphrase,
then the legacy passphrase derivation. Old passphrase forms are migration-only
read paths, not new-write formats.
Unknown marker versions fail closed. Errors retain the salts and markers needed
for recovery; cleanup follows verification through a fresh raw-key connection.

- A crash after marker publication but before rekey leaves a passphrase-keyed
  database. Recovery opens it with the matching old key and retries rekey.
- A crash after rekey but before marker cleanup leaves a raw-keyed database.
  Recovery's raw probe succeeds; it completes sidecar/marker cleanup without
  deriving a different key or repeating the rewrite.

An existing `.salt-migrating` migration targets raw presentation directly;
its pending salt must remain available until recovery finishes. Never discard
either migration marker to force an open. The `.salt` sidecar is an HKDF input,
distinct from SQLCipher's database-header salt. Retain it and the original
account or external-signer database secret. No derived page key is persisted.

Hardening is unchanged: pin `cipher_compatibility = 4`, retain
`cipher_memory_security`, `secure_delete` and `synchronous=FULL`, and do not
lower KDF iterations or introduce a compatibility fallback.

### Offline forensic and CLI opens

Exit every process using the account before inspecting or rekeying its files.
Use a SQLCipher CLI compatible with the pinned cipher format. For a migrated
database, the key statement is:

```sql
PRAGMA cipher_memory_security = ON;
PRAGMA key = "x'<64 HKDF hex>'";
PRAGMA cipher_compatibility = 4;
SELECT count(*) FROM sqlite_master;
PRAGMA secure_delete = ON;
PRAGMA synchronous = FULL;
```

Replace `<64 HKDF hex>` with exactly the hex encoding of the 32 derived bytes,
without angle brackets. A bare `PRAGMA key = '<64 HKDF hex>';` instead opens
the old passphrase format and cannot open the migrated database. Do not append
the HKDF sidecar salt to the raw key or substitute the header salt for it.
Preserve the normal hardening settings in any writable tooling connection.
Treat derived hex as a secret: do not place it in command arguments, shell/SQL
history, logs, telemetry, or shared forensic artifacts.

### Offline downgrade

Raw-keyed databases cannot be opened by app versions that only supply the
HKDF hex passphrase. Before downgrading, exit every process using the account, preserve
a consistent backup and all salt/secret material, and finish any interrupted
migration with the current binary. For each encrypted account database,
including the cache and external-signer databases, open with the raw syntax
above, verify a real schema read, then rekey to the original salted HKDF hex
*passphrase*:

```sql
PRAGMA secure_delete = ON;
PRAGMA synchronous = FULL;
PRAGMA rekey = '<64 HKDF hex>';
```

Close the connection and reopen a fresh connection in this order:

```sql
PRAGMA cipher_memory_security = ON;
PRAGMA key = '<64 HKDF hex>';
PRAGMA cipher_compatibility = 4;
SELECT count(*) FROM sqlite_master;
PRAGMA secure_delete = ON;
PRAGMA synchronous = FULL;
PRAGMA cipher_integrity_check;
PRAGMA integrity_check;
```

Verify the schema read and integrity checks before using the older binary. Keep the
`.salt` sidecar and original secret unchanged. This reverses key presentation
only; it does not reverse schema migrations or their downgrade refusal.
A fresh process running the current app migrates it to raw presentation again.

### Validation evidence

Local regressions reserve the database writer to force rekey failure, then
verify that the retained salt and markers allow recovery. A separate regression
exits a child process without SQLite cleanup after rekey commits, leaving raw-key
WAL frames over the old-key main file; reopening preserves both committed rows
and passes `integrity_check`. Neither test simulates a power failure.

On 2026-10-22, a disposable Rust harness on an AMD Ryzen AI MAX+ 395 ran
the dev-profile app and storage APIs against a newly created, current-schema
account database. It derived the same session HKDF bytes for both presentations,
downgraded the database offline, measured 21 opens, migrated it through
`MarmotApp::account_unread_summary`, and measured 21 raw-key opens. The separate
probe measurement used `open_hardened_sqlcipher` and its schema read. Cipher
memory security stayed enabled throughout; timings include connection close.

| Desktop operation (median) | Hex passphrase | Raw key | Ratio |
| --- | ---: | ---: | ---: |
| `SqliteAccountStorage::open_encrypted` | 81.865 ms | 21.077 ms | 3.88x |
| Hardened key + schema probe | 80.510 ms | 21.355 ms | 3.77x |

The app query's one-time migration took 129.973 ms and preserved a stored marker
row. Its telemetry reported one recovery probe and no cached-probe skips. This
fixture has no retained message history; these observations establish neither
an order-of-magnitude app-open improvement nor large-database rewrite cost.

The same day, a standalone C harness ran on a physical Pixel 8 Pro, Android 17
build `CP3A.261005.005/2026101601`. It used the pinned SQLCipher 4.17.0
amalgamation at rusqlite revision `5ae7fdf83085c595fd54f977b3a56ccacabaf16b`,
SQLite 3.53.3 and static OpenSSL 3.6.2. NDK r28c clang 19.0.1 targeted arm64
API 26 with `-O2 -DNDEBUG -fPIC` and the bundled Android SQLCipher defines;
OpenSSL used its Android configuration, `-O3` and assembly.

The passphrase and raw fixtures had identical schemas and three rows in separate
8,192-byte files. After three warmups, 21 paired opens alternated presentation
order. Each connection pinned compatibility 4 and enabled cipher memory security
before keying and reading the schema. Full runtime settings retained WAL,
`synchronous=FULL`, `secure_delete=ON`, memory temp store and untrusted schema.

| Pixel 8 Pro operation (median) | Hex passphrase | Raw key |
| --- | ---: | ---: |
| Open + cipher settings + key + schema read | 75.873 ms | 0.352 ms |
| Above + runtime pragmas | 75.878 ms | 0.356 ms |
| Above + close | 76.135 ms | 0.570 ms |
| Recovery probe + actual open (two connections) | 152.283 ms | 1.203 ms |

Both rekey directions preserved all three rows and passed `integrity_check` on
a fresh connection; wrong keys and the previous presentation returned
`SQLITE_NOTADB`. Rekey, checkpoint and close took 12.717 ms for upgrade and
84.530 ms for downgrade on this tiny fixture. Filesystem caches were warm;
there was no CPU pinning or thermal normalization. These are standalone
SQLCipher measurements, not Rust app-bucket, cold-storage or interrupted-rekey
device evidence.

### Outstanding release evidence

Acceptance for implementation is not security release sign-off or a measured
app-performance claim. Physical Android and iOS app evidence is still required:
capture `app_account_open` and `app_account_session_open` durations for first
migration and subsequent opens, together with
`app_sqlcipher_migration_probe_runs` / `app_sqlcipher_migration_probe_skips`
counters, and verify reopen and interrupted-migration behavior on both platforms.
Record device/build provenance and separate rewrite cost from steady-state open
cost. No iOS measurements or completed security release sign-off are asserted here.
