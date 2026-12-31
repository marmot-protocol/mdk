# AGENTS.md - marmot-c

C ABI bindings for the Marmot app runtime. For build, linking, ownership rules and per-feature C notes see `README.md`;
for every header function see `API-GUIDE.md`. Do not restate either here.

## Scope

- Own the versioned C ABI over `marmot-uniffi` for C/C++ and raw-FFI consumers.
- Own `cbindgen.toml` and `c-header.sh`, which generate `include/marmot.h`.
- Own `c-bindings.sh` (cdylib + staticlib + header + pkg-config staging into `output/`) and `examples/smoke.c`
  driven by `c-smoke.sh`.

## Known gaps

`scripts/check_c_binding_parity.py` is the authoritative list: it fails CI on any exported `Marmot` method without a C
wrapper, so every omission must be argued in its `DELIBERATELY_UNEXPORTED` allowlist.

C omits `Nip46SessionFfi::permissions`. Use `marmot_nip46_review_grants` for the review flow.

The three omitted signer methods (`register_external_signer`, `login_external_signer` and
`begin_external_signer_onboarding`) take a host-implemented
`ExternalAccountSignerFfi` trait (public key, sign event, NIP-04 and NIP-44 encrypt/decrypt); a C mapping needs a callback vtable
(function pointers + `user_data`) invoked from runtime worker threads, with owned-string return and error signalling
across the boundary. That deserves its own focused design + tests rather than a rushed vtable.

## Architecture

- `marmot-uniffi` is the single source of truth for FFI DTO shapes and the runtime object; this crate never talks to
  `marmot-app` directly. Every `…Ffi` record/enum has a `#[repr(C)]` mirror in `types` (one module per
  `marmot-uniffi` conversions module) built by `From<…Ffi>` and released by a `CFree` deep-free.
- `marmot-c-bindgen` emits concrete layouts, conversions and deep frees. Keep allocation and release paired in
  `../marmot-c-bindgen/src/fields.rs` for both records and tagged variants. The generated `OUT_DIR/src/types/mod.rs`
  selects families by UniFFI source module. Keep conversion tests in `src/tests/`. Preserve field order,
  discriminants and free symbols from `abi.json`. `just c-header` inlines the generated `OUT_DIR` modules for
  cbindgen directly without Cargo macro expansion or `RUSTC_BOOTSTRAP=1`.
- For a new conventional `Marmot` command, define the method and DTOs in UniFFI.
  Export new DTOs through `marmot_uniffi::conversions`. Run `just c-generate` to locate the
  [build outputs](../marmot-c-bindgen/README.md). Never commit them. Review argument types,
  field order and root frees before `just c-abi-write`. Keep shared documentation in UniFFI and describe
  C-specific ownership, pointer and lifetime rules in the generator. Do not add handwritten ABI declarations.
  For a mechanical migration run `just c-migration-check <base>`.
- `../marmot-c-bindgen/src/commands.rs` emits the panic guard, output preflight, input checks and runtime call.
  Keep shared readers and delivery helpers in `../marmot-ffi-runtime/src/abi.rs` and flattened record readers in
  `../marmot-c-bindgen/src/flat.rs`. Use the generator for
  [C-specific exceptions](../marmot-c-bindgen/README.md#existing-records). Do not register ordinary types or fields.
  Declare separate borrowed layouts and their array limits in `../marmot-c-bindgen/src/inputs.rs`.
  Register operation controls in `../marmot-c-bindgen/src/handles.rs`.
- `../marmot-c-bindgen/src/subscriptions.rs` generates opaque subscription and screen window handles. The runtime in
  `../marmot-ffi-runtime` owns blocking calls, callback tasks, and cancellation. Keep it independent of UniFFI.
  `marmot-c-bindgen` derives constructors, reads, snapshots, cancellation and paging from each UniFFI handle.
  Generate callbacks for infallible streams. Only relay liveness has a status-bearing callback.
- `../marmot-ffi-runtime/src/memory.rs` owns allocations and frees. `src/tests/memory.rs`
  serializes tests that compare the shared `alloc-audit` count before and after a deep free. The counter is process-wide: hold `audit::test_lock()` for the whole
  convert→assert→free window. `live_allocations()` panics on a thread without the lock; a callback thread whose test
  thread holds it reads `live_allocations_from_callback()`.
- `../marmot-c-bindgen/src/bindings.rs` emits the crate root and preserves public Rust paths. Keep constructor
  and options conversion in `../marmot-c-bindgen/src/lifecycle.rs`. Check both the C layout and error order:
  the first invalid policy wins before any string, store, root or relay read.
- Assign `MarmotStatus` codes and runtime trait mappings in `../marmot-c-bindgen/src/status.rs`.
  The native runtime owns thread-local error details. `../marmot-c-bindgen/src/callbacks.rs` generates the host store adapter. `../marmot-c-bindgen/src/commands.rs`
  checks attachment target arrays before client lookup. Window revisions use the borrowed record reader in `../marmot-c-bindgen/src/records.rs`.
- `src/tests/backups.rs` owns allocation-audited backup output deep frees, including the embedded Device/Backup
  provenance union. Reuse generic command/subscription preflight owners and the core restore lifecycle owners.
- `tests/` covers out-pointer preflight, secret-store client and identity/pseudonym behavior;
  `examples/smoke.c` is the C-side smoke driven by `c-smoke.sh`.

## Invariants

- No struct crossing the ABI is freed anywhere except its own `marmot_*_free`; frees are deep and NULL-tolerant;
  input structs and strings are borrowed and never freed or retained. Only root-returned types export a free —
  embedded types are released by their parent's deep-free.
- Every `extern "C"` body is wrapped in `ffi_guard` — panics must not unwind into C.
- Caller-supplied values cross as fixed-width integers, never `bool` or a mirror enum: booleans are `u8`
  (`memory::c_bool`, nonzero is true) and enums are `u32` discriminants validated with the generated
  `Mirror::from_c` (`MARMOT_STATUS_INVALID_ARGUMENT` when out of range). Constructing a Rust `bool`/enum from an
  out-of-range integer is undefined behavior before `ffi_guard` can catch anything. This covers direct parameters
  *and* fields of borrowed input structs (the `enum_val` field policy).
- Required out-pointers are validated and cleared at wrapper entry (`Abi::preflight`), before
  any async call, mutation, or subscription dequeue — a late NULL check reports failure after the side effect landed,
  so a retry duplicates a send and a consumed subscription item is lost.
- Bounded decode failures are not status errors: an input that is well-formed but yields no datum (empty, oversized,
  wrong family, a secret) returns `MARMOT_STATUS_OK` with the result out-pointer written NULL and the
  `MarmotReferenceDecodeError` reason in the second out-parameter — `marmot_decode_reference` is the intended
  precedent for future pure-call entry points; do not mint a per-call status for a data-shape failure. The other
  tier keeps a status: a result that decodes but cannot cross the C ABI unaltered (a U+0000-bearing coordinate that
  a NUL-terminated C string would silently alter) gets its own appended status (`MARMOT_STATUS_REFERENCE_UNREPRESENTABLE`),
  `*out` still NULL via `preflight_out_ptr`, and the reason out-parameter left untouched.
- Blocking calls go through `block_on_handle` — directly, or via `MarmotClient::block_on`, which is a thin call to it.
  Never `Runtime::block_on`/`Handle::block_on` directly: a C consumer may call the ABI from a subscription callback,
  which runs on the embedded runtime's own worker threads.
- `MarmotStatus` values are stable ABI: append, never renumber. Keep the variant set in lockstep with
  `marmot_uniffi::MarmotKitError`.
- Generate `include/marmot.h` with `just c-header`. Do not edit or commit it.
- When C declarations change, run `just c-abi-write`, check `just c-parity-gate` and commit `abi.json`.
  The release classifier and CI's comparison of a PR with its base read this inventory instead of building the header.
- When audited surface inputs (`crates/marmot-uniffi/{Cargo.toml,src/**}`, `crates/marmot-uniffi-macros/{Cargo.toml,src/**}`,
  or `crates/marmot-c-bindgen/src/surface.rs`) change, run `just c-surface-audit-write` to re-verify stub-versus-full
  equivalence and refresh `surface-audit.json` (or `just c-surface-audit-disable "<reason>"` when intentionally falling
  back to the full host build). `check_c_binding_parity.py --static` checks that an active manifest stays current.
- Host-supplied `group_id_hex` values are variable-length MLS `GroupId` bytes — do not validate them with the
  32-byte route-id/pubkey/message-id rule.
- No `tracing`/logging in this crate; error detail strings carry only what `MarmotKitError` Display already exposes.
- Keep this crate in lockstep with `marmot-uniffi` surface changes. Document ABI layout changes in a `changelog.d/`
  fragment and require matching headers/libraries. Workspace version bumps belong to an explicit user-directed release
  operation, as required by the root `AGENTS.md`; do not bump versions during feature or review-feedback work.
- `just c-parity-gate` checks command coverage, generated declarations and `…Ffi` record fields. Subscription methods
  other than constructors still match by name, so a method on another handle can hide a missing wrapper.

## Documentation contract

- Keep `README.md` as the C integration and ownership entry point. Update `API-GUIDE.md` for changes to
  every header function, including frees, handle methods, and compatibility shims.
  Run `just binding-docs-gate` to generate the references and check guide coverage. Review prose separately.
- Link shared runtime concepts and API-selection guidance from `marmot-uniffi/README.md`; describe
  C-only differences explicitly (blocking calls, timeouts, callbacks, deep frees, unsupported signer APIs).
  Do not copy shared contract prose into the C README.
- README feature notes describe current behavior: no "now"/"this change" narration or consumer-adoption issue links.
  The generic "regenerate `marmot.h` and use the matching library" rule lives once in README's Binary compatibility
  section; keep only feature-specific layout changes inline. Add each new `##` section to the Contents list.
  `.github/workflows/c-bindings.yml` ships this README in the release zip.
- Update the companion `docs/integration/<version>.md` for each release beginning with 0.10.2.
  Record layout, status/enum, ownership and callback changes require client adoption instructions,
  not just a changelog entry. Follow `release.md#release-documentation` and keep the matching
  header/library requirement explicit. Source support is not proof of artifact or client validation.

## Test ownership

- Keep shared command preflight proof at the real valid-state archive owner in `tests/c_abi/out_pointer_preflight.rs`.
  Generated record wrappers share that guard; per-export NULL smokes do not each prove mutation ordering.
  The queued-read owner must retain an actual queued item and an independently identified produced fence; an empty
  stream timeout or constructor success alone does not prove that a failed output delivery preserves an item.
- `src/subscriptions/tests.rs` owns the generic callback pump's borrowed nested payload, deep-free after callback return,
  natural-close terminal NULL, and cancellation of a receive that actually returned `Pending`. Clearing a callback
  requests cancellation; observe task completion separately before reclaiming callback context. Do not infer receive
  entry from a spawned thread or add production observation hooks for test ordering.
- Keep recovery-word root erasure proof through the actual public deep-free dispatch. A private test allocator may
  inspect selected still-live buffers immediately before their real deallocator; never read freed memory. Detached
  helper zeroization and balanced allocation counts alone do not prove root dispatch erases the retained words.
- Tagged DTO tables must fail when a source row maps to the wrong tag, then assert its literal payload before free.
  Conditional payload checks that silently skip a different variant do not own the conversion contract.

## Verification

```sh
cargo test --locked -p marmot-c --features alloc-audit
just c-smoke   # compiles scripts/rc-upgrade/driver.c, then compiles and runs examples/smoke.c (valgrind when available)
just c-parity-gate
just binding-docs-gate
```

Device-group host-entry owner: `marmot-c/tests/c_abi/secret_store_client.rs` runs an authenticated two-device link through a
local WebSocket relay through exported C calls, one device opened with the ordinary constructor and one with the
experimental alias, and no timing overrides. Keep shared option/open paths and the C options layout
unchanged, and never forward `test-policy-overrides` from the packagers.
