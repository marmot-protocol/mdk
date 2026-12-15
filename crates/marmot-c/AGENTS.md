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
wrapper, so every omission must be argued in its `DELIBERATELY_UNEXPORTED` allowlist. Today these are the
external-signer entry points (`register_external_signer`, `login_external_signer`, and
`begin_external_signer_onboarding`). They take a host-implemented
`ExternalAccountSignerFfi` trait (public key, sign event, NIP-04 and NIP-44 encrypt/decrypt); a C mapping needs a callback vtable
(function pointers + `user_data`) invoked from runtime worker threads, with owned-string return and error signalling
across the boundary. That deserves its own focused design + tests rather than a rushed vtable.

## Architecture

- `marmot-uniffi` is the single source of truth for FFI DTO shapes and the runtime object; this crate never talks to
  `marmot-app` directly. Every `…Ffi` record/enum has a `#[repr(C)]` mirror in `src/types/` (one module per
  `marmot-uniffi` conversions module) built by `From<…Ffi>` and released by a `CFree` deep-free.
- `src/macros.rs` generates the mirror surface: `c_mirror!` (struct + `From` + `CFree` + free entry point + list
  wrapper from a one-line-per-field spec), `c_enum!` (fieldless enums), `c_list!`. Enums with payloads (C tagged
  unions: markdown tree, events, subscription deltas) are written by hand in their type modules. cbindgen sees the
  expanded items because `just c-header` enables macro expansion (`RUSTC_BOOTSTRAP=1` on stable).
- `src/commands.rs` holds the `extern "C"` wrappers. `c_cmd!` generates the uniform ones from a one-line spec
  (`ffi_guard`, borrowed-input readers, `MarmotClient::block_on` onto the embedded tokio runtime, mirror conversion,
  out-pointer);
  commands with struct/byte inputs are hand-written below the macro block.
- `src/subscriptions.rs` and its submodules wrap subscriptions and screen windows as opaque handles.
  `c_subscription!` generates the shared surface (handle, callback type, blocking `*_next` with timeout → `MARMOT_STATUS_TIMEOUT`, shutdown →
  `MARMOT_STATUS_CLOSED`, callback install/clear/free); subscribe functions, snapshots, and per-subscription extras
  are hand-written.
- `src/memory.rs` is the only allocation chokepoint; the `alloc-audit` test feature counts live allocations so tests
  can prove deep-free completeness. The counter is process-wide: hold `audit::test_lock()` for the whole
  convert→assert→free window. `live_allocations()` panics on a thread without the lock; a callback thread whose test
  thread holds it reads `live_allocations_from_callback()`.
- `src/status.rs` owns `MarmotStatus` and the thread-local last-error channel. `src/secret_store.rs` (host secret-store
  callback vtable) and `src/attachment_{access,controls,history}.rs`
  hold hand-written surfaces outside `commands.rs`. `src/subscriptions/` holds the chat-window,
  conversation-window and attachment-control handles.
- `src/types/backups.rs` owns allocation-audited backup output deep frees, including the embedded Device/Backup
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
  *and* fields of borrowed input structs (`enum_val` in `c_mirror!`).
- Required out-pointers are validated and cleared at wrapper entry (`preflight_out_ptr` / `preflight_out`), before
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
- When C declarations change, run `just c-abi-write` and commit `abi.json`.
  The release classifier uses this inventory without building the header.
- Host-supplied `group_id_hex` values are variable-length MLS `GroupId` bytes — do not validate them with the
  32-byte route-id/pubkey/message-id rule.
- No `tracing`/logging in this crate; error detail strings carry only what `MarmotKitError` Display already exposes.
- Keep this crate in lockstep with `marmot-uniffi` surface changes. Document ABI layout changes in a `changelog.d/`
  fragment and require matching headers/libraries. Workspace version bumps belong to an explicit user-directed release
  operation, as required by the root `AGENTS.md`; do not bump versions during feature or review-feedback work.
- `just c-parity-gate` enforces command parity for `impl Marmot` and the subscription handles.
  Two things stay silent: new *fields* on an existing
  record (`c_mirror!` ignores what its spec does not name), and a new subscription method whose name another handle
  already mirrors (handle methods are matched by name, not per type). Re-read the record when upstream touches it.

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
  The generated `c_cmd!` record wrappers share that guard; per-export NULL smokes do not each prove mutation ordering.
  The queued-read owner must retain an actual queued item and an independently identified produced fence; an empty
  stream timeout or constructor success alone does not prove that a failed output delivery preserves an item.
- `subscriptions.rs` owns the generic callback pump's borrowed nested payload, deep-free after callback return,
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
cargo test -p marmot-c --features alloc-audit
just c-smoke   # compiles and runs examples/smoke.c (valgrind when available)
just c-parity-gate
just binding-docs-gate
```

Device-group host-entry owner: `marmot-c/tests/c_abi/secret_store_client.rs` runs an authenticated two-device link through a
local WebSocket relay through exported C calls, one device opened with the ordinary constructor and one with the
experimental alias, and no timing overrides. Keep shared option/open paths and the C options layout
unchanged, and never forward `test-policy-overrides` from the packagers.
