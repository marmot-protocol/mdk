# AGENTS.md - marmot-uniffi

UniFFI bindings (MarmotKit) for the Marmot app runtime. For integration concepts, API selection and platform setup see
`README.md`; for the exported method inventory see `API-GUIDE.md`. Do not restate either here.

## Code map

- `src/lib.rs`: the `Marmot` object, constructors and `MarmotOptions`; `src/errors.rs`: `MarmotKitError`.
- `src/commands/`: `#[uniffi::export] impl Marmot` blocks, one module per feature family.
- `src/conversions/`: `…Ffi` records/enums and their conversions from `marmot-app` types, one module per family.
- `src/subscriptions.rs`, `src/subscriptions/`: subscription objects and screen-window handles.
- `src/markdown.rs` (Markdown display DTOs), `src/secret_store.rs` and
  `src/external_signer.rs` (host callback traits), `bindgen/src/bin/uniffi-bindgen.rs` (binding generator; it rewrites
  UniFFI's Swift async helper so throwing calls forward task cancellation, and fails generation if that helper
  changes). `swift-support/CancellableSubscriptions.swift` adds throwing receives for the non-throwing ones;
  `src/swift_awaits_completion.rs` lists the `survives_cancellation` exports Swift still awaits to completion.
- `src/tokio_runtime.rs`: MarmotKit's process-wide multi-thread Tokio runtime and `spawn_export`, which every async
  export runs through (see `crates/marmot-uniffi-macros`).
- `kotlin-support/`: hand-written `MarmotAndroid` and keyring JNI shim copied next to generated Kotlin.
- Backup wrappers live in `commands/backups.rs` and `conversions/backups.rs`; the real held-pointer owner checks
  default feature refusal, active runtime/compatibility condition forwarding, FinishedAttempt after held real I/O,
  stale operation tokens and observer close without replaying core restore/history tests; native command calls do not
  prove generated-language execution.
  `conversions/conversation_window/tests.rs` owns typed provenance cache visibility; existing generated Swift/Kotlin
  projection smokes own payload/phase lift-lower and host command signatures.
- `tests/`: Rust smoke tests plus the Swift/Kotlin sources driven by the `*-smoke.sh` scripts;
  `tests/runtime_threads.rs` drives exports the way the scaffolding does and checks which threads run MDK work.

Expose `marmot-app` behavior through bindings, following [MDK's host boundary](../../docs/marmot-architecture/overview/app-core-boundary.md#host-app-boundary).

## Scope

- Own the UniFFI export surface over `marmot-app` for Swift (iOS and macOS) and Kotlin (Android) consumers.
- Own build/packaging scripts: `xcframework.sh` (Swift + iOS XCFramework), `xcframework-macos.sh` (Swift + macOS
  XCFramework), `kotlin-bindings.sh` (Android JNI libs + generated Kotlin), `package-ios-artifacts.sh`,
  `package-macos-artifacts.sh`, `validate-ios-artifact.sh`, `validate-macos-artifact.sh`, `validate-swift-package.sh`,
  `validate-swift-package-macos.sh` (backed by shared `apple-*.sh` helpers), and `validate-android-artifact.py`.
- Own `apple-privacy.py`, `apple-privacy/`, `validate-apple-privacy.py`, `validate-apple-archive.py`,
  and `test-apple-privacy.py` for SDK declarations and resource delivery into Apple app archives.
- Own `marmotkit-release-profile.env` and `marmotkit-hot-crates.toml`, the canonical Rust release profile and
  builder-owned hot-crate `opt-level = 3` overrides for distributable MarmotKit artifacts.
- Own `release-profile-json.py`, `release-profile-archive.py`, and `test-release-profile.py` for provenance JSON
  and native-archive bitcode checks.
- Keep exact-head candidate packaging in `bindings-profile.yml` (`workflow_dispatch`).
- Build scripts retain complete no-argument builds and expose generation/native/assembly phases for release CI.
  Native and host library features must match in every phase. Never pass test-policy timing overrides.
  Keep `test-build-phases.py` covering phase isolation, required assembly inputs and deployment/strip behavior.
  Shared Swift generation feeds both Apple assemblers; transfer phase inputs only from the same workflow run.
- Own the host Swift/Kotlin DTO round-trip checks: `chat-projections-smoke.sh`, `options-smoke.sh`,
  `details-markdown-smoke.sh` and `usage-diagnostics-smoke.sh`.
- Own the host Swift/Kotlin reference-decode checks: `reference-smoke.sh` — the same SDK-built tokens the C smoke
  pins, through the generated bindings; requires `swiftc`/`kotlinc` like the DTO smokes.
- Own `build-provenance.py`, `test-build-phases.py`, `test-android-artifact.py` and `test-native-archive.py`.
- Own `marmotkit-endpoints.env` build-time defaults for relay-telemetry OTLP and optional product-analytics route
  URLs. Audit delivery has no build-time default; hosts configure it at runtime.
- Keep generated bindings out of git; host apps vendor artifacts from `output/` after running the scripts.

## Invariants

- The Rust API in `src/` is the source of truth for both Swift and Kotlin — scripts package, they do not fork types.
- Export async methods with `#[marmot_uniffi_macros::on_tokio_runtime]` directly above `#[uniffi::export]`, never
  with `async_runtime = "tokio"`: UniFFI's `async_compat` fallback runs every MDK task on one thread and part of each
  call on the host's thread. Mark subscription receives (`next`, `next_update`) `#[marmot_uniffi_macros::receive]`
  so a cancelled wait never consumes an update, and work that must outlive a cancelled call
  `#[marmot_uniffi_macros::survives_cancellation]`. Kotlin and Swift cancel every other async export at any
  `.await`, so an export whose steps a cancel could tear (a durable or external effect, then an awaited step that
  must follow) takes that marker, and `src/swift_awaits_completion.rs` lists it. Constructors enter `tokio_runtime::handle()` so
  construction-time spawns land on the same runtime. Keep the worker count small (`tokio_runtime::worker_threads`) and workers abortable `tokio::spawn`
  tasks; see README.md#threading-model.
- Android consumers must call `MarmotAndroid.initialize(context)` before constructing `Marmot` (Keystore JNI via
  `ndk-context`).
- Android JNI libraries build with `--crate-type cdylib` (enabling thin LTO), `CARGO_PROFILE_RELEASE_STRIP=symbols`,
  and `-Wl,--icf=safe`; `arm64-v8a` and `x86_64` also link with 16 KB ELF load alignment
  (`-Wl,-z,max-page-size=16384` and `-Wl,-z,common-page-size=16384`) through extra flags on the final
  library `cargo rustc` invocation, so configured Cargo rustflags are left in place. 32-bit ABIs keep the
  NDK default page size.
  `validate-android-artifact.py` checks the packaged bytes; ZIP alignment does not repair a 4 KB `PT_LOAD`.
- Endpoint env vars set route URLs only; bearer tokens and runtime secrets stay with the host app.
- Build and validate an Apple artifact against the same deployment target. Objects compiled under
  `MACOSX_DEPLOYMENT_TARGET` / `IPHONEOS_DEPLOYMENT_TARGET` report exactly that minimum, and the validators fail on a
  minimum *newer* than expected, so validating against a lower number fails. macOS publishes at `15.0`.
- Package Apple static libraries as native objects. Apple target invocations build with `--crate-type staticlib`
  (without `lib` or `-C embed-bitcode=no`) so thin LTO consumes workspace and dependency bitcode directly.
  After cargo writes each `.a`,
  `release-profile-archive.py --sanitize` removes leftover `__LLVM` / `__bitcode` segments and
  MH_OBJECT section-level `__LLVM` leftovers from every member, including toolchain
  `compiler_builtins` objects; it does not skip names or accept raw LLVM bitcode.
  Rust's `llvm-tools-preview` component supplies `llvm-objcopy` to rewrite sections,
  symbols and relocations; do not implement custom Mach-O offset rewriting.
  Archive reconstruction uses Apple `libtool` to regenerate alignment and symbol
  indexes, preserves duplicate object names, and replaces the original only after
  validation. Never copy an old symbol index into a rewritten archive.
  This is not a symbol strip: `marmotkit-release-profile.env` still pins `strip=none`
  and `debug=0`, and the packagers publish that profile as provenance. Package the sanitized native
  archives as raw-library XCFramework slices. Render the feature-selected privacy declaration
  from the packaged source's `apple-privacy/` and publish it separately with a checksum; also include it in the
  existing provenance bundle. Never stage resource-bearing framework wrappers or another complete-package ZIP.
  Consumers must synchronize binary, Swift and privacy inputs and declare the privacy resource in their Swift target.
  Validate the actual released inputs in app/notification-extension archives: privacy delivery, static linking, real
  Rust references, dSYM UUIDs, and no codeless framework stub. Keep Rust debug policy separate from privacy packaging.
- The generated Swift binding is platform-independent, so releases publish `MarmotKit-<id>.swift` exactly once, from
  the iOS job. `package-macos-artifacts.sh` records its SHA-256 in the macOS manifest but must not emit the file;
  emitting it would collide with the iOS asset name on the shared release. The release job asserts both hashes match.
- Timeline and reply-preview `media` is an ordered `Vec<MediaAttachmentOutcomeFfi>`; a rejected `imeta` attachment
  stays in place as `Rejected { attachment_index, rejection }` with a stable `MediaAttachmentRejectionKindFfi`
  (mdk#1787). Timeline rows and `parse_media_imeta_tag` are the surfaces that carry the typed reason, and they must
  report the same kind and detail for the same tag. `list_media` is the downloadable-only gallery view: it returns
  accepted records only, numbered by tag position so its `attachment_index` matches the timeline outcome, and it
  deliberately does not emit a record for a rejected attachment (a gallery host renders placeholders from the timeline
  row, and mdk#1448 replaces `list_media`). Route all three through `marmot_app::parse_media_attachment` / the shared
  outcome helpers; do not reintroduce a `filter_map(.ok())` that drops the verdict in the timeline projection.
- Host-supplied `group_id_hex` values are variable-length MLS `GroupId` bytes, not Nostr `nostr_group_id` route handles.
  Accept non-empty opaque MLS group ids, including the 16-byte ids OpenMLS generates for MDK today, and do not validate
  them with the 32-byte route-id/pubkey/message-id rule.
- Name lower-stack types through `marmot_app`: the account and session errors and the identity-proof signer types.
  This crate does not depend on `cgka-engine` (mdk#2602).
- Keep `MarmotKitError`'s UniFFI metadata, variant docs included, under UniFFI's 16 KiB metadata buffer: an overflow
  fails the build with `self.size + string.len() < BUF_SIZE` at the enum. Variant docs say what the host should do;
  keep rationale for reviewers in code comments, which are not exported.
- Keep binding changes in lockstep with `marmot-app` public API changes, but do not bump the workspace version as part
  of feature, fix, binding, or review-feedback work. Workspace versions are bumped only as an explicit, user-directed
  release operation; UniFFI records, enums, object methods, and error variants may change while the current workspace
  version remains unchanged.

## Documentation contract

- Every exported constructor, runtime or object method, free function, and foreign callback needs an
  authored entry in `API-GUIDE.md`. Update the guide in the same PR as API changes.
  `just binding-docs-gate` checks guide coverage and generates `API-REFERENCE.md` with exact Rust signatures
  and source links. Do not commit generated references. Review prose, records, enums, and binding ABI separately.
- Keep the README's recommended/compatibility/lower-level selection table accurate. Do not describe
  a supported primitive as deprecated simply because a chat-screen projection exists. State a
  replacement and its scope for compatibility recommendations; claim formal deprecation only when
  the source actually declares it. Preserve non-chat consumers.
- Retire a method in two steps. First mark it in its rustdoc and in both guides, "Deprecated since <version>: use
  `<replacement>`", with a `### Deprecated` fragment for each binding. It keeps working in that release and the next.
  After that, once no White Noise app (iOS, Mac, Android, Linux) calls it outside its copy of the generated bindings,
  delete it together with its C function, under `### Breaking changes`.
- Keep detailed contracts in `CHAT-LIST-ROWS.md`, `CONVERSATION-WINDOW.md`, `LOCAL-SENDS.md`, `POLLS.md`,
  `ATTACHMENT-HISTORY.md`, `ATTACHMENT-ACCESS.md` and linked architecture docs; make the README the discoverable
  entry point rather than accumulating unindexed release snippets. Source/binary pairing, ownership, cancellation,
  local/network behavior, pagination, localization and privacy must be explicit for new public surfaces.
- README feature sections describe current behavior, not the change that introduced it: no "now", "this change",
  milestone labels (C4/C5/…), consumer-adoption issue links or version-bump notes. Put "regenerate bindings with the
  matching library" in the README's Compatibility section once instead of repeating it per feature; keep only
  feature-specific rollback/migration hazards inline. Add each new `##` section to the README Contents list.
  Other docs deep-link README anchors (`#integration-guide-and-api-reference`, `#interactive-account-onboarding`,
  `#selected-chat-list-presentation`, `#history-may-be-incomplete-notices`, `#deletion-provenance-and-custom-events`,
  `#localization-privacy-and-diagnostics`); `git grep 'marmot-uniffi/README.md#'` before renaming a heading.
- Onboarding admission: persisted generation/pending state supplies durable admission checks after restart; the
  retirement watch only supplies prompt wake-up for the live runtime. They are not interchangeable — do not add
  watch-only caching or prune retirement senders. Test holds stay test-only and keep explicit interleaving coverage.
- Starting with 0.10.2, every release needs `docs/integration/<version>.md` alongside concise
  `docs/release/<version>.md`. Follow `release.md#release-documentation`: compare the prior tag,
  distinguish required migration/default changes from optional adoption and automatic fixes,
  include Swift/Kotlin/C implications and concrete consumer validation. Link both directions and
  update `docs/integration/README.md`. Never move an existing tag for a later documentation supplement.

## Test ownership

- Prepared-cache contrasts must follow actual App producer and persistence invariants. In particular, use supported
  stored timestamps and respect joint retention policy/expiry pinning; a constructible row is not evidence that
  production can change that field independently. Account for coalesced replacement snapshots: the cache can miss
  intermediate states, so paired database writes alone do not prove key-field redundancy. Preserve cold-versus-cached
  bytes and typed provenance proof.
- Assert Markdown display semantics through typed AST fields. Observe `Debug` formatting when it is itself the
  privacy contract, including concrete records generated by redaction macros.

## Verification

Regenerate and smoke-test bindings after API changes:

```sh
./crates/marmot-uniffi/xcframework.sh
./crates/marmot-uniffi/xcframework-macos.sh
./crates/marmot-uniffi/kotlin-bindings.sh
cargo test -p marmot-uniffi
cargo test -p marmot-app -p marmot-app-tests
```

Feature builds (release artifacts enable these exporters):

```sh
just android-check                                   # fast arm64-v8a cross-check (same check as CI's rust-android-check)
cargo check -p marmot-uniffi --features otlp-export
cargo check -p marmot-uniffi --features product-analytics-export
```

Static gates covering this crate (all in `just fast-ci`): `just binding-docs-gate`, `just binding-build-gate`,
`just apple-privacy-gate`, `just release-profile-gate`, `just c-parity-gate`. When editing
`crates/marmot-uniffi/Cargo.toml` or `crates/marmot-uniffi/src/**`, run `just c-surface-audit-write` to re-verify
C surface-stub equivalence against the full host library and refresh `crates/marmot-c/surface-audit.json` (or
`just c-surface-audit-disable "<reason>"` if the change intentionally requires the full host build).

Chat-screen DTO changes also use `just uniffi-projections-smoke swift` (requires `swiftc`) and
`just uniffi-projections-smoke kotlin` (requires `kotlinc` and `MDK_KOTLIN_CLASSPATH` containing JNA with native
libraries, Android platform, annotations, and coroutines jars). Options, Details Markdown and
usage-diagnostics DTO changes use the matching `./crates/marmot-uniffi/<name>-smoke.sh swift|kotlin` with the same
requirements. `options-smoke.sh swift|kotlin` also opens through the kept experimental alias. These host checks
do not replace release-artifact or device validation.

Release-artifact checks (after `xcframework.sh`):

```sh
./crates/marmot-uniffi/validate-ios-artifact.sh crates/marmot-uniffi/output/MarmotKit.xcframework 18.0
./crates/marmot-uniffi/validate-swift-package.sh \
  crates/marmot-uniffi/output/MarmotKit.xcframework - crates/marmot-uniffi/output/MarmotKit.swift
```

macOS release-artifact checks (after `xcframework-macos.sh`, which needs `OTLP_EXPORT=1` for packaging):

```sh
./crates/marmot-uniffi/validate-macos-artifact.sh crates/marmot-uniffi/output/macos/MarmotKit.xcframework 15.0
./crates/marmot-uniffi/validate-swift-package-macos.sh \
  crates/marmot-uniffi/output/macos/MarmotKit.xcframework - crates/marmot-uniffi/output/macos/MarmotKit.swift
```

For Android NDK prerequisites and initialization see README.md#kotlin--android.

Device-group host-entry owner: `marmot-c/tests/c_abi/secret_store_client.rs` runs an authenticated two-device link through a
local WebSocket relay through exported C calls, one device opened with the ordinary constructor and one with the
experimental alias, and no timing overrides. Keep shared option/open paths and the C options layout
unchanged, and never forward `test-policy-overrides` from the packagers.
