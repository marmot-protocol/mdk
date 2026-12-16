# MDK — Marmot Development Kit

MDK is the Rust implementation of [Marmot](https://github.com/marmot-protocol/marmot), an end-to-end encrypted group
messaging protocol built on [MLS (RFC 9420)](https://www.rfc-editor.org/rfc/rfc9420) with Nostr identity. It powers
White Noise: the protocol engine, encrypted storage, Nostr transport, the app runtime behind the mobile bindings, and the
`wn` command-line app. AI agent integrations live in [Marmot Agents](https://github.com/marmot-protocol/marmot-agents).

The protocol specification lives in [marmot-protocol/marmot](https://github.com/marmot-protocol/marmot). This repository
holds the implementation, its architecture notes, conformance tests, formal models, and release tooling.

## Contents

- [Find your way](#find-your-way)
- [Chat with an AI agent](#chat-with-an-ai-agent)
- [The `wn` command-line app](#the-wn-command-line-app)
- [Build an app on MDK](#build-an-app-on-mdk)
- [How MDK is built](#how-mdk-is-built)
- [How convergence works](#how-convergence-works)
- [Crate map](#crate-map)
- [Development](#development)
- [Releases](#releases)
- [License](#license)

## Find your way

| I want to… | Start here |
| --- | --- |
| Talk to AI agents over Marmot / White Noise | [Marmot Agents](https://github.com/marmot-protocol/marmot-agents) |
| Use White Noise from a terminal (CLI, daemon) | [`wn` guide](crates/cli/README.md) |
| Integrate MDK into an iOS, macOS, or Android app | [MarmotKit integration guide](crates/marmot-uniffi/README.md) |
| Integrate from C or another raw-FFI host | [C ABI guide](crates/marmot-c/README.md) |
| Upgrade an app to a new MDK release | [Version upgrade guides](docs/integration/README.md) |
| Understand the Marmot protocol | [Marmot specification](https://github.com/marmot-protocol/marmot) |
| Understand MDK's architecture | [Architecture index](docs/marmot-architecture/index.md) |
| Understand how clients agree on group state | [How convergence works](#how-convergence-works) |
| Contribute code | [Development](#development) |
| Cut a release | [Release guide](release.md) |

## Chat with an AI agent

AI agent connectors and runtime integrations (formerly `wn-agent` and `integrations/` in this repository) have moved to
[Marmot Agents](https://github.com/marmot-protocol/marmot-agents). Previous `wn-agent-v*` releases remain archived on
this repository's GitHub Releases page for historical reference.

## The `wn` command-line app

`wn` manages accounts, relays, KeyPackages, chats, groups, and messages. `wnd` is the background daemon that keeps
accounts synced and serves the CLI. Install both from a checkout:

```sh
cargo install --path crates/cli --locked --bins
```

The [`wn` guide](crates/cli/README.md) covers configuration, a two-account quick start against local relays, the full
command map, the daemon, and JSON output for scripting.
Every build can [link and list account devices](crates/cli/README.md#device-linking) through `wn devices` and a
persistent `wnd`.
The explicit `wn devices link reset --confirm` action discards only the local hidden device-group copy before fresh
code pairing; ordinary chat data and credentials survive, while admission and membership limits still apply.
`WN_DEVICE_GROUPS=0` turns it off.

## Build an app on MDK

Apps embed MDK through the multi-account app runtime ([`marmot-app`](crates/marmot-app/README.md)), exposed as:

- **MarmotKit** — UniFFI bindings for Swift (iOS, macOS) and Kotlin (Android). Start with the
  [integration guide](crates/marmot-uniffi/README.md), then the [method guide](crates/marmot-uniffi/API-GUIDE.md)
  and [distribution notes](crates/marmot-uniffi/DISTRIBUTION.md).
  Every constructor opens with [device groups](crates/marmot-uniffi/README.md#device-groups) on.
- **Marmot C** — a C ABI over the same runtime, with ownership and blocking-call rules in the
  [C guide](crates/marmot-c/README.md) and every symbol in its [API guide](crates/marmot-c/API-GUIDE.md).

For unreleased signatures, download `binding-references-*` from the relevant
[CI run](https://github.com/marmot-protocol/mdk/actions/workflows/ci.yml). Unpack it into `crates/`
in a checkout of that run's commit so the source links work. Tagged C release bundles ship both
references under `references/`. To generate both locally, install cbindgen 0.29.4 and run `just binding-docs-gate`.

Each release ships a concise [release note](docs/release/) and a detailed [upgrade guide](docs/integration/README.md)
with required changes, new defaults, and optional features. The latest is [0.22.0 → 0.23.0](docs/integration/0.23.0.md);
read every intervening guide when skipping releases. Read docs at the tag matching your binaries — `master` may describe
unreleased APIs.

## How MDK is built

MDK separates the protocol engine from storage, transport, and application concerns so each can be tested, replaced,
and reasoned about on its own:

```text
 apps (MarmotKit / C)        wn CLI · wnd
            └──────────────────────┘
                     marmot-app        multi-account runtime, projections
                     marmot-session    account-device runtime over one encrypted session
                     cgka-engine       OpenMLS group state machine + commit convergence
                     storage-sqlite    SQLCipher persistence (one DB per account-device)

 transport-nostr                     the relay plane: shared relay sessions, delivery, directory fetches
 transport-nostr-peeler / -adapter   Nostr events ⇄ engine messages, relay I/O
 marmot-account                      account homes, signing keys, secret storage
```

- The engine is generic over a storage trait and knows nothing about Nostr; transport code lives in the peeler and
  adapter.
- Nostr plays three roles — identity, app message format, and (pluggable) transport. See
  [Nostr's role](docs/marmot-architecture/overview/nostr-role.md).
- For the full picture, start with the [executive summary](docs/marmot-architecture/overview/executive-summary.md),
  [target architecture](docs/marmot-architecture/overview/target-architecture.md), and
  [protocol boundary](docs/marmot-architecture/overview/protocol-boundary.md), all linked from the
  [architecture index](docs/marmot-architecture/index.md).

## How convergence works

In Marmot, commits are the consensus log. Clients fetch from several relays, see messages in different orders, and may
come back online holding commits from abandoned branches. Every honest client that receives the same valid messages must
still land on the same epoch and group state. The engine — not relay order or timestamps — picks the canonical branch.

| To understand… | Read |
| --- | --- |
| The convergence model | [Distributed convergence](docs/marmot-architecture/distributed-convergence.md) |
| The engine's canonicalization contract | [Canonicalization contract](docs/marmot-architecture/cgka-engine-canonicalization-contract.md) |
| Temporal convergence and device-linking models | [Lifecycle models and implementation correspondence](formal/liveness/README.md) |
| How it is tested: scenarios, vectors, generated chaos, property tests | [Conformance simulator](crates/cgka-conformance-simulator/README.md) |
| Multi-process and container campaigns | [Campaign runner](crates/convergence-campaign-runner/README.md) |
| Formal proofs and how they map to Rust tests | [Convergence model](formal/tamarin/README.md), [pairing authentication](formal/pairing/README.md) |
| What the engine owns and leaves out | [`cgka-engine`](crates/cgka-engine/README.md) |

## Crate map

| Area | Crate | What it is |
| --- | --- | --- |
| Engine | [`cgka-engine`](crates/cgka-engine/README.md) | OpenMLS-backed group state machine and commit convergence |
| | [`traits`](crates/traits/README.md) (`cgka-traits`) | Shared traits and cross-boundary types |
| Storage | [`storage-sqlite`](crates/storage-sqlite/README.md) | SQLCipher persistence for engine, session, and simulator |
| | [`fs-private`](crates/fs-private/README.md) | Owner-only file, directory, and socket creation |
| | [`media-store`](crates/media-store/README.md) | Encrypted per-file media store: file format and file lifecycle |
| Transport | [`transport-nostr-peeler`](crates/transport-nostr-peeler/README.md) | Nostr event ⇄ engine message boundary |
| | [`transport-nostr-adapter`](crates/transport-nostr-adapter/README.md) | Relay I/O behind an injectable client |
| | [`transport-nostr`](crates/transport-nostr/README.md) | The relay plane: per-account relay sessions, delivery and directory fetches |
| App | [`marmot-session`](crates/marmot-session/README.md) | Account-device runtime over an encrypted engine session: publish, routing, KeyPackages; [tests](crates/marmot-session/README.md#tests) |
| | [`marmot-account`](crates/marmot-account/README.md) | Account homes, signing keys, secret storage |
| | [`marmot-pairing`](crates/marmot-pairing/README.md) | Device pairing: the code both screens show before a new device links (unreleased) |
| | [`marmot-app`](crates/marmot-app/README.md) | Multi-account app runtime, projections and host background controls used by every front end |
| | [`marmot-app-tests`](crates/marmot-app/README.md#run-the-tests) | marmot-app's integration tests, kept in their own package so the library's unit tests compile alongside the library |
| | [`nostr-directory`](crates/nostr-directory/README.md) | Directory of other people's public Nostr data: lookups, search, KeyPackage resolution |
| | [`marmot-observability`](crates/marmot-observability/README.md) | Diagnostics exporters: relay telemetry, product analytics and its consent state, audit delivery |
| | [`marmot-markdown`](crates/marmot-markdown/README.md) | Pure-Rust CommonMark + Nostr display parser (`#![forbid(unsafe_code)]`) |
| | [`marmot-markdown-ast`](crates/marmot-markdown-ast/README.md) | Owned Markdown types and serde implementations |
| | [`marmot-forensics`](crates/marmot-forensics/README.md) | Append-only JSONL forensic audit schema |
| Bindings | [`marmot-uniffi`](crates/marmot-uniffi/README.md) | MarmotKit: Swift and Kotlin bindings; [native-host test recipe](crates/marmot-uniffi/NATIVE-HOST-TESTS.md) |
| | [`marmot-uniffi-bindgen`](crates/marmot-uniffi/bindgen) | Generates Swift and Kotlin from the MarmotKit host library |
| | [`marmot-uniffi-macros`](crates/marmot-uniffi-macros/README.md) | Runs MarmotKit's async exports on its own Tokio runtime |
| | [`marmot-c`](crates/marmot-c/README.md) | C ABI bindings |
| Front ends | [`cli`](crates/cli/README.md) (`wn-cli`) | `wn` and `wnd` |
| Verification | [`cgka-conformance-simulator`](crates/cgka-conformance-simulator/README.md) | Multi-client scenarios, vectors, chaos, property tests |
| | [`convergence-campaign-runner`](crates/convergence-campaign-runner/README.md) | Distributed container/VM campaigns |
| | [`marmot-fuzz`](fuzz/README.md) | Bounded parser fuzzing harnesses, synthetic corpora, and triage CLI |
| | [`formal/tamarin`](formal/tamarin/README.md) | Tamarin models for convergence and lifecycle |
| | [`formal/pairing`](formal/pairing/README.md) | Symbolic pairing authentication and Welcome binding |
| Build | [`workspace-hack`](crates/workspace-hack/README.md) | Generated: one feature set per third-party dependency across every build |

## Development

The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml); most tasks run through [`just`](Justfile).

<details>
<summary>Nix / NixOS (x86_64 Linux)</summary>

From this checkout, enter the environment in [`flake.nix`](flake.nix):

```bash
nix --extra-experimental-features 'nix-command flakes' develop
```

The FHS shell provides Clang, pkg-config, nextest, cargo-audit, cargo-hakari,
cargo-llvm-cov, cbindgen, valgrind, Python with uv, Tamarin, Java for TLC and rustup.
Rustup reads the toolchain and required components from
[`rust-toolchain.toml`](rust-toolchain.toml). Cargo keeps its usual `target/`
output directory; entering the shell deletes it once it passes 50 GB (set
`MDK_TARGET_LIMIT_GB` to change the limit) unless a build or test is running from it.
The packages are pinned by [`flake.lock`](flake.lock) and [`flake.nix`](flake.nix); no global `nix-ld`
configuration is required.

For a single command, use the app entrypoint rather than `nix develop -c`,
whose arguments the FHS shell hook does not forward:

```bash
nix --extra-experimental-features 'nix-command flakes' run . -- rustc --version
```

The relay recipes need a separate `docker compose` command, provided by rootless
Podman with Docker compatibility. The FHS shell replaces the host's `/usr`, so
clients installed in `/usr/bin` are unavailable inside it. Run relay recipes
outside the shell on those hosts, or install the client through Nix on the host.

</details>

```sh
just fast-ci                         # formatting, static gates, CI's two clippy passes, classical-engine check & pin tests
cargo test -p <crate>                # targeted tests for the crate you changed
just ci                              # full local parity with GitHub CI (slow)
```

Team pull requests run a ~1-minute static gate (there is no merge queue):
verified commit signatures, formatting, static/contract gates (the tracing audit
among them), `cargo-audit`, and commit-trailer checks (enforcing `Local-Checks:`,
`Local-Review:`, `Release-Impact:`, and `changelog.d/` consistency on every PR,
plus `just dependents-nextest` on team fast PRs). External/fork
pull requests, read-only org members, and `ci:full` / manual runs execute the
full `ci.yml` matrix on GitHub-hosted runners: workspace clippy, WASM build,
Android arm64-v8a cross-check, every workspace test with the `ci` nextest
profile, the CLI and relay end-to-end suites, simulator lanes, C bindings, iOS
clippy, Windows filesystem contracts, and Tamarin checks.
`Required CI` must pass before a change lands. Post-merge `Canary` verification
runs continuously on `master` (bare-metal Linux Canary advances the protected
`canary` branch; hourly `.github/workflows/canary.yml` runs the 6-shard full
cross-platform matrix and conditional `bindings-profile.yml` under a serialized
`macos-packaging` concurrency group whenever `master` moves). Master pushes run
`ci.yml` only to refresh Rust dependency caches when `Cargo.lock`, a
`Cargo.toml`, the toolchain pin, Cargo config or `ci.yml` changes.

To test several signed PRs together, dispatch [Batch check](.github/workflows/ci-batch.yml)
on `master`. Give it up to eight independent, ready PRs from this repository,
in priority order. For example, `gh workflow run ci-batch.yml --ref master -f 'prs=42 57'`.
It tests the combined tree first. On failure it splits the group, keeping
earlier passing changes. A passing retry blocks the whole batch. If `master`
or a PR head moves during the check, start a new run.

Batch check runs Rust formatting, affected nextest suites and the simulator
smoke when applicable. It can reuse passing commands from the last successful
batch on `master` after verifying its attestation. The key covers the command,
runner, tools, shared files, fixtures and Cargo dependencies. This assumes
crates declare their dependencies and do not read unrelated crates' Rust
sources during builds or tests. Use normal CI for stacked PRs, submodules,
toolchain changes or changes to `.cargo/` or the `Justfile`.

Download the `batch` artifact, even on a partial failure. `report.json` lists
the pinned heads, changes to test files, checks run or reused, and refusals.
For a failed check, apply its `repro-*.patch` to the recorded base in a
disposable checkout and run the command in the report. Treat PR code as untrusted.
To verify a passing subset, start with a clean checkout at the current
`origin/master` and set `batch` to the absolute path of the downloaded folder:

```bash
(
  set -euo pipefail
  git fetch origin master
  test "$(git rev-parse HEAD)" = "$(git rev-parse FETCH_HEAD)"
  gh attestation verify "$batch/report.json" -R marmot-protocol/mdk --deny-self-hosted-runners \
    --source-ref refs/heads/master --source-digest "$(git rev-parse HEAD)" \
    --signer-workflow marmot-protocol/mdk/.github/workflows/ci-batch.yml
  echo "$(jq -er .sha256 "$batch/report.json")  $batch/batch.patch" | sha256sum --check
  git apply --index "$batch/batch.patch"
  test "$(git write-tree)" = "$(jq -er .tree "$batch/report.json")"
)
```

Check that the PR heads still match. The workflow never pushes or merges.
Review the combined patch and submit it through the usual signed PR process.

Linux builds that run `prepare-build` and workspace test shards keep unused
SDKs when the runner has at least 32 GiB free. Below that threshold they
remove unused SDKs. The builds stop if less than 32 GiB remains after cleanup.
Workspace prechecks skip cleanup at 64 GiB.

Archive consumers verify
the checksum and require the manifest's expanded size plus a 2 GiB disk reserve
before extraction, regardless of whether cleanup ran.

To compare archive layouts before merge, run
`gh workflow run ci.yml --ref <branch> -f archive_layout_experiment=true` on a
branch at the exact revision under investigation. This also runs the normal
manual CI suite. After merge, you can dispatch [Archive layout experiment](.github/workflows/archive-layout-experiment.yml)
directly. The experiment builds once and compares fourteen
full-archive `slice:14` consumers with two binary-local groups of seven slices,
balanced by selected test counts, not measured duration. Download the one-day
diagnostics: compare archive bytes and creation time, download/extraction time,
and test-duration skew within each layout. Compare paired runs; do not add
medians from unrelated jobs. Main CI defaults stay unchanged until measurements show an
improvement without worse tail latency or lost coverage.

Add `ci:full` and re-run all jobs to run the full `ci.yml` matrix on a pull
request; `ci:apple` adds the iOS clippy and MarmotKit native host checks in
`ci.yml`. Complete Android and Apple candidate packaging does not run
automatically on pull requests or `master` pushes; run
`gh workflow run bindings-profile.yml --ref <branch>` when a change needs
packaged candidate validation before merging, and the
[daily RC workflow](release.md#daily-release-candidates) builds and validates the same
packages from the verified `canary` branch tip.
Existing nightly and weekly campaigns retain their wider coverage.

Common targeted runs:

```sh
cargo test -p cgka-engine
cargo test -p cgka-conformance-simulator                            # scenarios, vectors, property tests
cargo test -p cgka-conformance-simulator --features conformance-slow  # wider property-test run
just wasm-check                                                     # compile-check browser WASM libraries
just android-check                                                  # compile-check marmot-uniffi for Android arm64-v8a (needs NDK)
just tamarin                                                        # formal models
just flake-report                                                   # rank tests that failed an attempt in recent CI runs
just flake-stress <package> '<filter>' [count]                      # rerun a filter with no retries to prove a flake fix
just dependents-nextest [base]                                      # test changed crates and every crate depending on them
just scale-tier [--list | --lane <name> | --dry-run]                # run the bare-metal / weekly scale & process-kill tier
just test-timing-ratchet                                            # fail when test files gain sleeps or sub-second timeouts
just workspace-hack                                                 # regenerate the workspace-hack after a dependency or feature change
just prune-checkouts [--dry-run]                                    # remove merged ovnfs checkouts; clear merged worktrees' target/
just target-size-guard [--dry-run]                                  # delete target/ once it passes 50 GB (the dev shell runs it)
just pr-trailers-check                                              # validate Local-Checks, Local-Review, and Release-Impact trailers
just bisect-agent-contract                                          # run unit and synthetic-repo tests for the revert-only Bisect Agent
just rc-release-contract                                            # test 3-layer SemVer RC classifier, publisher, and promotion guards
just promote-rc <rc-version> [override-version]                     # promote a verified SemVer RC to a formal Stable cohort
```

The CLI's real-relay end-to-end tests need the local relay stack:

```sh
just relay-up
just e2e-test
just relay-down
```

Notes:

- **Stack size.** [`.cargo/config.toml`](.cargo/config.toml) sets `RUST_MIN_STACK=4194304` for Cargo-launched tests and
  debug binaries; unoptimized OpenMLS can overflow the default 2 MiB thread stack. Export the same value if you run a
  debug binary directly.
- **WASM.** `just wasm-check` is a compile-only gate for `cgka-traits`, `cgka-engine`, and `transport-nostr-peeler` on
  `wasm32-unknown-unknown` (`rustup target add wasm32-unknown-unknown`; set `CC_wasm32_unknown_unknown` to a Clang with a
  wasm32 backend if needed). It does not claim browser support for storage, the runtime, bindings, or the CLI.
- **Debug info and incremental builds.** Dev and test builds keep only line tables (file:line backtraces) for workspace
  crates, build dependencies at opt-level 1 without debug info, and skip incremental compilation, whose caches were
  most of a local `target/`. Build with `CARGO_PROFILE_DEV_DEBUG=full` when you need locals in a debugger, and with
  `CARGO_INCREMENTAL=1` for a tight edit-rebuild loop on one crate. The Nix shell also compresses linked line tables.
- **Bindings libraries.** Test builds skip the bindings' staticlibs (and `marmot-c`'s cdylib); `marmot-uniffi` keeps
  its cdylib for the Swift smokes. Packaging scripts request `cargo rustc --lib --crate-type cdylib,staticlib,lib`.
- **Workspace-hack.** Every crate takes the generated [`workspace-hack`](crates/workspace-hack/README.md) as a
  dev-dependency, so test builds of any subset of the workspace reuse the same third-party artifacts; library and
  release builds of selected packages (`-p`) are unaffected (a `--workspace` build without tests compiles the hack
  too; pass `--exclude workspace-hack` there). After changing a dependency or its features, run `just workspace-hack`
  and commit the result; the `Rust audit` CI job fails otherwise.
- **Integration tests.** A crate's test files are modules of a few multi-module harnesses (`tests/<harness>/main.rs`),
  so each crate links its test stack a few times instead of once per file. Select a file with
  `cargo nextest run -p <crate> --test <harness> -E 'test(/^<file>::/)'`. A file whose tests need a process to
  themselves (a global allocator or tracing subscriber) or a dedicated CI lane stays a standalone `tests/<file>.rs`.
- **Commits** must be cryptographically signed.

## Releases

MDK versions the whole workspace as one compatibility cohort and publishes separate artifact tracks from the same
commit: the source snapshot (`v<version>`), MarmotKit bindings
(`marmotkit-v<version>`), and the C bindings (`marmotc-v<version>`). The [release guide](release.md) is the checklist;
per-release notes live in [`docs/release/`](docs/release/).
Run `just rust-lines <commit>` to count Rust lines by crate, or pass a previous release tag as a second argument
to include the change since that release.

The root and crate `CHANGELOG.md` files list changes by release. Changes not yet released sit beside each one in
`changelog.d/`, one Markdown file per change, so pull requests never edit the same changelog lines. The release PR folds
them into `CHANGELOG.md` with `just changelog-release <version>`; `just changelog-gate` checks them.

Daily release candidates are built from the verified `canary` tip. Publication requires simulator and convergence
checks, both binding tracks, and a recovery test that opens a Stable account with the candidate. Promote a
verified RC with `just promote-rc <rc-version>`. See [daily release candidates](release.md#daily-release-candidates).

## License

[MIT](LICENSE).
