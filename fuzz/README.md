# marmot-fuzz

Bounded native fuzzing harnesses, synthetic regression corpora, and local triage tooling for MDK's untrusted-input parsing and ingest boundaries.

## Targets

| Target | Seam | Exercised entrypoints |
| --- | --- | --- |
| `nostr_peeler` | `transport-nostr-peeler` | `NostrTransportEvent` JSON/tag/hex conversions, `NostrMlsPeeler::{prepare_group_message, peel_group_message, wrap_group_message}`, `NostrInboxSealer::{open_account_gift_wrap, unseal_with_provenance, seal_welcome, sealed_welcome_event_len}` across classical `kind 444` and PQ `kind 442` (`pq_wrap: Some(...)`) welcomes |
| `mls_ingest` | `cgka-engine` | `openmls_projection::{project_mls_message, replay_openmls_messages, materialize_openmls_candidate_paths, canonicalize_openmls_batch, canonicalize_stored_openmls_messages}`, `StoredMessagePayload::decode`, `Engine::{ingest_with_audit_context, retry_deferred_peels, advance_convergence_inputs}` across both classical `0x0001` and post-quantum `0x0020` + `ProtocolProfile::Current` + `ReInit` (`0x8010`/`0x8011`/`0x8014`) fixtures |
| `marmot_media_events` | `marmot-app` | `parse_media_attachment`, `media_attachment_from_imeta_tag`, `media_attachment_outcomes_from_tags`, `media_attachment_outcomes_from_media_json`, `MediaAttachmentReference::build_imeta_tag`, `decode_received_event` |
| `marmot_markdown` | `marmot-markdown` via `marmot-uniffi` | `TimelineMessageRecordFfi::from` for a received kind-9 record (FFI input cap, pure-Rust Markdown parse, both AST conversions) on a thread sized like a host thread (512 KiB optimized, 2 MiB debug); an abnormal abort ends the worker and is recorded as `worker_aborted` |
| `image_headers` | `marmot-app` | `inspect_image` (the PNG/APNG, GIF, WebP and JPEG header walker that admits sticker and custom-emoji assets) and `media::avatar::validate` (fetched profile pictures and decrypted group images, with each declared media type); an admitted image must match its magic bytes and stay within 4096 px per side, 4096² pixels, with a 200-frame limit for stickers and custom emoji |
| `nip19_references` | `nostr-directory` | `decode_reference` in the event and identity contexts and `account_id_hex_from_ref`, on raw text and on checksum-valid bech32 built from the input under each NIP-19 prefix so mutations reach the TLV decoders; the event context never resolves an identity or a secret, and identity resolution agrees with account-id parsing |
| `attachment_sniff` | `marmot-app` | `sniff` and `sniff_bytes` (the hand-written signature, ZIP-directory and disk-image checks behind every received attachment's verified kind) and `AttachmentVerification::of_bytes` with a declared type and file name, on a body the input can widen past the ZIP limits with a run of zeros; short or stopped reads give the in-memory verdict or none, reads stay inside the body and each read within its head, tail or directory limit, the verdict does not depend on the declared type, a ZIP's directory scan only raises its open class, a written name's extension is the verified kind's or a sender's that names the kind, opens as code on bytes that may be code, or (on unrecognized bytes) claims no recognized kind, an image, audio, video or PDF never opens as code, and written and displayed names stay bounded and display-safe |
| `pq_welcome` | `transport-nostr-peeler`, `cgka-traits` | `decode_nostr_welcome_wrap_key_v1` (`0x8014`) on raw bytes and on framed keys mutated from a valid one, so input reaches the ML-KEM modulus and X25519 low-order checks; `NostrInboxSealer::unseal_with_provenance` on `kind 442` rumors with arbitrary content and tags, on envelopes the harness HPKE-seals around arbitrary plaintext to retained, expired and unknown wrap keys, and on `seal_welcome` round trips. An admitted `0x8014` value re-encodes byte for byte and can be sealed to; only a retained, unexpired key opens a Welcome; once decapsulation succeeds the only failure is `Malformed` |
| `uniffi_media` | `marmot-uniffi` | `parse_media_imeta_tag`, `TimelineMessageRecordFfi::from`, `TimelineReplyPreviewFfi::from`, `MediaAttachmentReferenceFfi::{try_from, into}`, `MediaAttachmentOutcomeFfi::from`, `verify_public_nostr_event_json` |
| `marmot_pairing` | `marmot-pairing` | `PairingMessage::from_content` across kinds `452..=456` and invalid/boundary kinds, canonical round-trip via `to_content`, cross-kind rejection, widened PQ signature-key bounds (`<= 4,096` B), and `MAX_CONTENT_LEN` (`10 KiB`) enforcement |
| `app_components` | `cgka-traits`, `cgka-engine` | Untrusted binary/JSON codecs for `0x800e` (`decode_device_roster_v1`, `decode_device_roster_update_v1`, `apply_device_roster_update_v1`), `0x800f` (`decode_device_tag_v1`, `decode_device_tag_content_v1`), `0x8010` (`decode_group_reinit_{component,origin}_v1`, `decode_reinit_leaf_proof{_content}_v1`), `0x8011` (`decode_marmot_authorization_proof`, `decode_account_identity_proof_v3`, `decode_account_identity_proof_v3_tbs`), `0x8013` (`decode_leaf_instance_v1`, `LeafInstanceV1::from_hex`), and `ReInit` kinds `462`/`463` (`ReInitKeyPackageRequestV1::decode`, `ReInitKeyPackageOfferV1::{decode_binary, decode_base64}`); every admitted value must re-encode canonically |
| `pq_app_wire` | `marmot-app`, `cgka-engine` | `marmot-push-v2` wire parsers (`parse_push_repair_ask_v2`, `parse_encrypted_token_v2_header`, `parse_push_gossip_v2`, `parse_notification_trigger_parts_v2`, `parse_notification_trigger_rumor_v2`), `cgka_engine::push_v2` Ed25519 + ML-DSA-44 signing and ratchet-tree verification, kind `478` PQ seed JSON (`account_pq_seed::decode`), and kind `473` `HistoryDelivery::decode` |

## Resource bounds and privacy rules

Every target enforces hard per-input caps before reaching decoders:

- Max input bytes: `65_536` (`64 KiB`)
- Max collection elements (tags, relays, JSON elements): `64`
- Max JSON nesting depth: `16`
- Max multi-step sequence length: `32`
- Max campaign worker threads: `2`, max campaign budget per target: `180s`

Harnesses use only synthetic keys, synthetic timestamps, in-memory/temp restrictive storage (`0700` dirs / `0600` files via `fs-private`), and zero network calls. Corpus inputs and triage reports must never contain real accounts, keys, IDs, pubkeys, relay URLs, plaintext, or ciphertext; URLs in corpora are restricted to `.example`, `.invalid`, `.test`, or synthetic loopback/non-public IP literal fixtures.

## Common commands

Replay all checked-in seeds and regression fixtures:

```sh
cargo run --locked -p marmot-fuzz --bin marmot-fuzz -- replay --target all
cargo nextest run -p marmot-fuzz --locked
```

Run a bounded mutation campaign against one target or all targets:

```sh
cargo run --locked -p marmot-fuzz --bin marmot-fuzz -- \
  fuzz --target nostr_peeler --iterations 10000 --max-seconds 120 --jobs 2 --seed 1476
```

Run the corpus privacy and size check:

```sh
cargo run --locked -p marmot-fuzz --bin marmot-fuzz -- privacy-check --path fuzz/corpus
```

## Crash triage and regression promotion

Given a failing input file `<crash-file>`:

```sh
./fuzz/scripts/triage.sh <target> <crash-file> <regression-slug>
```

The script runs:

1. Delta-debugging minimization (`marmot-fuzz minimize`) using fresh subprocess replays (`replay-one`) matching the initial failure class and exit code while rejecting CLI/IO errors (`2`).
2. Kill-bounded fresh-process reproduction verification (`marmot-fuzz replay-one --timeout-seconds ...`, treating target failure `1` or timeout `124` as confirmed reproduction and rejecting exit `2`).
3. Privacy and size gate verification (`marmot-fuzz privacy-check`).
4. Prints the staged artifact path so a developer can fix the underlying bug and promote the minimized synthetic reproducer into `fuzz/corpus/<target>/regressions/<regression-slug>.bin` alongside a deterministic unit test.

## Why a single stable-Rust engine

`marmot-fuzz` runs as a single stable-Rust, offline `--locked` fuzzing engine without nightly dependencies:

- [`rust-toolchain.toml`](../rust-toolchain.toml) pins the stable Rust version.
- Root builds forbid unlocked nightly `Cargo.lock` drift.
- The 15-minute nightly workflow (`.github/workflows/fuzz-nightly.yml`) relies on warm `shared-key: rust-test` stable cache reuse from `.github/workflows/ci.yml`.
- Both 10,000-iteration campaigns (with killable worker subprocesses) and out-of-process delta-debugging minimization run deterministically offline without nightly toolchains.
