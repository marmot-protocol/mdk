# marmot-c-bindgen

Generate Rust wrappers for the [C ABI](../marmot-c/README.md) from the same compiled UniFFI interface that Swift and Kotlin use. Run from the workspace root:

```sh
just c-generate
just c-parity-gate
```

`cargo build -p marmot-c` generates the Rust modules in Cargo's `OUT_DIR`. `just c-generate` runs the same generator without compiling `marmot-c`. It prints the inspection directory under `marmot-c-host`. Do not commit the output. `just c-parity-gate` checks it against the UniFFI interface and the published C declarations.

The build script needs Python 3.10 or later and `rustfmt` (Python 3.11 or later is required to reuse Cargo's main `target/debug/` build directory and the audited UniFFI surface stub; Python 3.10 lacks `tomllib` and falls back to building the full host `marmot-uniffi` crate with `--target <host>`). Direct `cargo build -p marmot-c` runs (without `MARMOT_C_PREBUILT_GENERATED_DIR`) and release packaging (`c-bindings.sh`) always build the authoritative full host `marmot-uniffi` library. For preparation (`--prepare-generated`), `just c-generate`, `just c-header`, and `just c-parity-gate`, `check_c_binding_parity.py` uses a tiny self-contained surface `.rlib` compiled against only `uniffi` and `marmot-uniffi-macros` under `marmot-c-host/surface/` (skipping `marmot-app`, its dependency graph, and the ~400 MiB `cdylib` link) only when POSIX `fcntl` locking is available, host and conditional Cargo target rustflags pass no `--cfg`, `crates/marmot-uniffi` and `Cargo.lock` pass live self-containment checks (empty default features, no `build.rs` or `.udl`, crates.io-only `uniffi` and `marmot-uniffi-macros` trees, no non-`uniffi*` transitive dependency depending on `uniffi*`), and `crates/marmot-c/surface-audit.json` is active with SHA-256 digests matching every file in `crates/marmot-uniffi/{Cargo.toml,src/**}`, `crates/marmot-uniffi-macros/{Cargo.toml,src/**}`, and `crates/marmot-c-bindgen/src/surface.rs` byte-for-byte. Any un-audited edit to those files, changed `uniffi` version, `MARMOT_C_DISABLE_SURFACE_STUB=1`, missing `fcntl` (such as Windows), or stub build/probe failure falls back automatically to building the full host `marmot-uniffi` library into a private `CARGO_TARGET_DIR` sharing Cargo's main `CARGO_BUILD_BUILD_DIR` (retrying in isolated `marmot-c-host` on unusable host artifacts such as `+crt-static` or stripped symbols). After editing `crates/marmot-uniffi`, run `just c-surface-audit-write` to verify byte-for-byte equivalence against the full host `marmot-uniffi` library and refresh `crates/marmot-c/surface-audit.json` (or `just c-surface-audit-disable "<reason>"` if the change intentionally uses a construct that requires the full host build). `check_c_binding_parity.py --static` checks that an active manifest stays current. `just dependents-nextest`, `just c-migration-check`, and `c-smoke.sh` publish the ten formatted Rust modules under a content-addressed directory in `marmot-c-host/generated/` and export `MARMOT_C_PREBUILT_GENERATED_DIR` so `build.rs` copies them straight into `OUT_DIR`.

## Adding a method

Export a synchronous or async `Marmot` method. It can return a value directly or a `Result` with `MarmotKitError`. Commands take scalars, strings, byte buffers, fieldless enums, string lists, message tags and borrowed records. Results can be unit, a scalar, a string, bytes, an enum, a record or a list of strings or records. Optional strings and records use nullable pointers. Export new DTOs through `marmot_uniffi::conversions`.

The generator reads the UniFFI method, not a second list of C signatures. The C header inherits the method documentation and names the matching free function. Edit shared descriptions in UniFFI. Add C-only instructions about pointers, ownership and callback lifetimes where the generator emits those arguments. [Command lowering](src/commands.rs) preserves older C names and parameter order.

The generator reuses existing mirrors and input readers. [Flat inputs](src/flat.rs) expand sticker references, onboarding options and moderation settings into C parameters. For vote and edit history, [command lowering](src/commands.rs) checks the timestamp and ID together before looking up the account. A Rust string alone cannot tell the generator whether a host needs secret erasure or JSON encoding.

Review field order, presence flags and ownership before updating the ABI inventory for a new API. A root result owns its nested values. Only the root gets a public free function. After editing `crates/marmot-uniffi`, run `just c-surface-audit-write` to re-verify byte-for-byte surface stub equivalence and refresh `crates/marmot-c/surface-audit.json` (or `just c-surface-audit-disable "<reason>"` when intentionally using a construct that requires the full host build).

## Existing records

The generator places published records and enums from `account.rs` in `types::account`. A new module needs no C file. Stable UniFFI metadata identifies the crate but not the source file, so the generator reads the file name for routing and the compiled interface for fields, tags and documentation. New command results need no registration. Cargo regenerates the modules when `abi.json` changes.

[The ABI snapshot](../marmot-c/abi.json) preserves field order, inline optional enums, integer discriminants, boolean widths and the names of root and list frees. New fields follow the published fields in UniFFI order. [Module routing](src/owners.rs) preserves older Rust import paths. `ROOT_MODULES` lists the commands and handles exposed through the original attachment, file upload and emoji install modules. Conversion tests live in [marmot-c/src/tests](../marmot-c/src/tests/).

[Record generation](src/records.rs) handles borrowed and scalar inputs, secret erasure, JSON-encoded strings, nullable string lists and flattened targets. The header cannot tell the generator which strings contain secrets or embedded NULs. Keep those rules explicit.

[Layouts](src/layouts.rs) cover separate borrowed representations and variants that share C fields. [Input readers](src/inputs.rs) validate array bounds and read only the fields selected by the caller. Check error precedence when changing the order of those reads.

## Client construction

[The crate root](src/bindings.rs) exposes the generated modules and keeps the original Rust import paths. [Client generation](src/lifecycle.rs) reads the constructors and `MarmotOptions` from UniFFI. The C layout and the order in which the binding checks inputs are separate contracts. A null options pointer selects the zero-initialized C policies. Both configuration constructors check the relay, attachment and cursor policies before reading labels or the secret store.

Each client owns a Tokio runtime. Constructors enter it before opening the account home. Freeing a client drops the app before shutting down the runtime. A host thread waits for worker cleanup. A callback running on Tokio cannot wait for its own worker, so shutdown continues in the background.

## Enums and errors

Published tags keep their order even when UniFFI reorders variants. New tags append. [Enum generation](src/enums.rs) pins the order of integer inputs without a named C enum. Inline optional enums default to the first published tag unless an existing ABI uses another sentinel.

Assign each new `MarmotKitError` a permanent number in [status.rs](src/status.rs). The generator rejects missing or duplicate assignments. [NIP-46](src/nip46.rs) checks each reason against the shared status mapping. Sessions keep a weak reference to the creating client so another client cannot adopt them.

## Subscriptions and callbacks

For a cursor or revision owned by its containing record, register the UniFFI object in `BORROWED` in [handles.rs](src/handles.rs). Required and optional object fields both use pointers. Only versions registered in `CLONEABLE` can outlive their record through a standalone read or clone.

Register a caller-owned operation control in `CONTROLS`. It needs an infallible `new()` constructor. The generator checks the signatures for cancellation and progress reads. Progress records must contain only scalars and flat enums because the caller supplies their storage. Add a new progress record and its enums to `abi.json` first: the generator finds their C types there.

Return a `…Subscription` object from a `Marmot` method and export it from `marmot_uniffi::subscriptions`. Its async `next` returns an optional item. Cargo generates the handle, constructor, timed read, callback registration and free when it builds `marmot-c`. A synchronous `snapshot` and a `cancel` method add matching C functions. Fallible reads use blocking delivery so callers receive the error status. Relay liveness also has a callback with a status argument.

A callback borrows its item on the worker that converts and frees it. New payloads do not need `Send`. [The type generator](src/owners.rs) preserves `Send` for the owned mirrors that already exposed it. Clearing a callback requests cancellation. Keep `user_data` alive until the last running call returns.

The [secret-store generator](src/callbacks.rs) checks parameter names as well as types: swapping a label with a key would leave the C signature unchanged. It copies required callbacks into non-null function pointers. The adapter erases temporary write buffers and returns each successful load buffer to the host, including invalid UTF-8. Only a successful constructor transfers `user_data`.

[Deployment setters](src/lifecycle.rs) read all inputs before replacing a field. In particular, relay limits pair each relay with the byte limit at the same index. Push keys come from the preset.

## Checking generated bindings

Run `python3 scripts/c_binding_inventory.py --json` to find the Rust owner of each C declaration. The report flags custom layouts and conversions for review. Finding an owner does not prove ABI compatibility.

Every published declaration must come from the generated build directory. Runtime code still validates inputs, manages memory and implements callbacks. Run `just c-migration-check <base>` with the Git revision before the migration. It checks the generated header against the ABI inventory, compares the inventory with the base and runs allocation-audit tests. Run `just c-smoke` to exercise both library formats from C.
