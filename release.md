# MDK Release Guide

This file is the release checklist for MDK itself and generated binding bundles (MarmotKit and Marmot C) used by app
repos. AI agent connectors and integrations (formerly the `wn-agent` track) have moved to
[Marmot Agents](https://github.com/marmot-protocol/marmot-agents).

## Release Tracks

MDK uses one workspace version as the compatibility cohort and separate tag prefixes for each artifact track.
That keeps tightly coupled crates, bindings, and binaries easy to reason about while still letting us publish only the
artifact that changed.

Current tracks:

- Whole-workspace releases use tags like `v0.9.0`. These identify a versioned source snapshot of the protocol draft,
  Rust workspace, CLI, daemon, app runtime, storage, transports, and binding source crates. MDK
  `0.9.0` is the unifying workspace bump above the previous `0.8.0` release.
- MarmotKit binding releases use tags like `marmotkit-v0.9.0`. These build generated app-consumable binding bundles
  from `crates/marmot-uniffi` and attach them to a GitHub Release.
- Marmot C binding releases use tags like `marmotc-v0.9.0`. These build the C ABI bundle (shared/static library,
  `marmot.h`, pkg-config file) from `crates/marmot-c` and attach it to a GitHub Release.

Historical `wn-agent-v*` tags and GitHub Releases remain archived on this repository for reference; new agent releases
live in [Marmot Agents](https://github.com/marmot-protocol/marmot-agents).

Future binary or package tracks should follow the same shape, for example `wn-cli-v0.9.0`, only
when those artifacts become independently consumed release surfaces.

When multiple tracks correspond to the same source snapshot, create the tags on the same commit:

```sh
git tag -a v0.9.0 -m "mdk v0.9.0"
git tag -a marmotkit-v0.9.0 -m "MarmotKit v0.9.0"
git tag -a marmotc-v0.9.0 -m "Marmot C v0.9.0"
git push origin v0.9.0 marmotkit-v0.9.0 marmotc-v0.9.0
```

The workspace is not published to crates.io today. The root `Cargo.toml` has `publish = false`, and the crates depend
on each other through workspace paths. Treat Git tags and GitHub Releases as the release surface unless that changes.

## Version Rules

Use the root `Cargo.toml` workspace version as the release version for the Rust workspace, CLI, daemon, app
runtime, and generated bindings:

```toml
[workspace.package]
version = "0.9.0"
```

Use the same version number in:

- `v<version>` for the whole workspace;
- `marmotkit-v<version>` for generated app binding bundles;
- `marmotc-v<version>` for the C ABI bundle;
- `crates/cli/CHANGELOG.md` for CLI-visible changes.

The tag prefix names the artifact track. The numeric version names the compatibility cohort. It is fine for one track to
skip versions when it has no changed artifact to publish. Do not reuse the same track/version tag for a different commit.

Title GitHub Releases with the version first so release lists group artifacts by compatibility cohort:

- whole-workspace source releases: `v0.9.3 - MDK`;
- MarmotKit binding releases: `v0.9.3 - MarmotKit`;
- Marmot C binding releases: `v0.9.3 - Marmot C`.

For a full cohort release across all three current tracks, use the coordinator:

```sh
just release-all 0.9.3
```

This creates `v<version>`, `marmotkit-v<version>`, and `marmotc-v<version>` on the same
`origin/master` commit, creates the MDK source GitHub Release with generated notes starting from the previous `v*` tag,
pushes the artifact tags, waits for the MarmotKit and Marmot C release workflows, verifies expected release
metadata/assets, and marks the MDK source release as Latest.

To stage the same cohort for manual review, leave every GitHub Release draft:

```sh
just release-all-draft 0.9.3
```

Draft mode creates draft release objects after each tag is pushed. The MarmotKit and Marmot C workflows upload their
assets into those draft releases and leave them draft, so a human can review and publish them from GitHub.

For a no-op rehearsal:

```sh
just release-all-dry-run 0.9.3
```

Use a new version when public behavior changes. That includes:

- UniFFI records, enums, object methods, async methods, or error variants;
- app runtime behavior that iOS or Android depends on;
- CLI or daemon commands and JSON output;
- protocol, transport, storage, or vector changes that downstream users need to pin.

Before `1.0.0`, treat `0.<minor>.0` as the breaking-compatibility line and `0.<minor>.<patch>` as the compatible bugfix
or packaging line. Avoid `0.0.x` releases unless every update is intentionally a breaking experiment.

### Development versions

Between releases, master carries the next minor version with a `-dev` suffix. Once a cohort release such as `0.13.0`
is published, open a follow-up PR that moves the root workspace version, workspace package versions in `Cargo.lock`,
and vector `conformance_version` values to `0.14.0-dev`. Nothing is tagged or published under a `-dev` version; the
next initial release PR replaces it with the release version.

While master is on `-dev`, nothing is tagged or published under that version; the next release stamps the release
version onto the verified RC source commit or initial release PR.

Point releases such as `0.13.1` come from a `release/0.13` branch cut at the `v0.13.0` tag, with only the fixes
cherry-picked onto it and the stable version on that branch. master stays on `0.14.0-dev`. The release coordinator and
publishing workflows still require release commits reachable from `origin/master`, so extend those checks before
cutting the first point release from a release branch.

### Daily release candidates

Every day `.github/workflows/rc-releases.yml` builds SemVer Release Candidates (MarmotKit for iOS, macOS, and Android,
and Marmot C) strictly from the verified `origin/canary` branch tip (never unverified `master`). It is
scheduled for 00:17 UTC, and skips immediately when `origin/canary` matches the previous published RC's `source_sha`.

RCs are for staging and client integration testing. Pin a formal Stable release (`v<version>`) for production, or
promote a verified RC directly via `.github/workflows/promote-release.yml` (`just promote-rc <rc_version>`).

- **3-layer SemVer classification (`scripts/classify_release_impact.py`).** Each RC compares `origin/canary` against
  the latest reachable stable `vX.Y.Z` tag across three layers (max-wins):
  1. Mechanical UniFFI (`crates/marmot-uniffi/src/`) and C ABI (`crates/marmot-c/include/marmot.h`) signature and type
     diff, emitting `rc/signature_delta.json` and Markdown deltas for downstream White Noise client agents.
  2. Mechanical SQLite migration detector (`crates/storage-sqlite/src/base/migrations/`): any new or modified migration
     triggers `minor` because downgrade across schema migrations is unsupported.
  3. Commit trailers (`Release-Impact: none | patch | minor`) and pending `changelog.d/` fragments (`### Breaking changes`
     triggers `minor`).
  Breaking changes target `0.(X+1).0-rc.N`; compatible changes target `0.X.(Y+1)-rc.N`. Counter `N` (`>= 1`) increments
  monotonically across all tracks and deleted tag names are never reused. No version change is committed on
  `master` for an RC.
- **Publication gates.** `simulator-nightly` and `convergence-hardening` run on the exact `origin/canary` commit. The
  nightly job runs the shared simulator suite once for both, so the hardening gate runs only the public app catalogs.
  At the same time, MarmotKit and Marmot C wait for the shared macOS `release-lane`, build in parallel and stage draft
  pre-releases. After the C bundle is ready, the upgrade gate pins the latest published Stable and uses the candidate
  Linux library to open its encrypted accounts. It checks queued delivery, sealed and unsealed Welcomes, and a commit
  the relay stored without acknowledging it to the writer. The publish job requires the upgrade result for the exact
  draft C archive, and both verification gates to pass, before publishing both pre-releases and advancing `rc-meta`.
  The unsealed Welcome case pairs the Stable writer with a v0.23.0 recipient whose KeyPackage lacks the
  post-quantum wrapping key. This forces the writer to use the loopback NIP-46 signer. If the candidate asks for new permissions, the fixture
  approves them through the public signer API without replacing the stored pairing or retrying the invitation.
- **Failed publication.** If a build or the upgrade gate fails before publication starts, `cleanup-drafts` drops
  unpublished drafts. Start a new workflow run after cleanup. If only `simulator-nightly` or `convergence-hardening`
  fails or is cancelled, the finished drafts stay: re-run the failed jobs to verify again and publish them, or start a
  new run, which replaces drafts of the same version. The publish job refuses a candidate once a newer RC is
  out. If publication fails partway through, rerun the publish job; the remaining
  drafts stay in place.
- **`rc-meta` branch.** After publishing, `rc_release.py publish` writes a GitHub-signed commit to the orphan `rc-meta`
  branch containing `rc/latest.json`, `rc/signature_delta.json`, `rc/impact_report.json`, `rc/integration-notes.md`, and
  `rc/releases/<rc_version>.json`. Client repositories consume `rc/latest.json` and `rc/signature_delta.json` for
  automated staging bumps.
- **Retention.** Every scheduled run deletes RC pre-releases and legacy `*-nightly.*` pre-releases older than 30 days,
  protecting the RC named in `rc/latest.json` and never touching formal Stable releases or `marmotkit-snapshot-*` tags.
- **Runner sharing.** An RC waits up to three hours for running cohort releases, promotions, and MarmotKit snapshots to
  finish, then skips the day. Once an RC is building, formal releases, promotions, and snapshots wait up to three hours
  for it.
- **Failures.** Scheduled failures open or comment on the single open issue titled `"RC release failed"`.

Rehearse with a manual dispatch; a publishing dispatch must run from `master`:

```sh
gh workflow run rc-releases.yml --ref master -f dry_run=true     # plan, 3-layer impact report, and signature delta only
gh workflow run rc-releases.yml --ref master -f build_only=true  # build both tracks without hardening gates or publish
```

To rerun an upgrade case, download `upgrade-inputs.json` from the run's `rc-upgrade` artifact and get the matching Stable
and candidate Linux C bundles with their `.sha256` files. Use the workflow run's revision.
For the unsealed case or the full suite, download `marmot-c-linux-x86_64-0.23.0.zip` from
[`marmotc-v0.23.0`](https://github.com/marmot-protocol/mdk/releases/tag/marmotc-v0.23.0) beside the Stable bundle.
The runner checks its pinned SHA-256 and source commit before compiling the recipient driver.
Select `queued-send`, `owed-welcome`, `owed-unsealed-welcome`, or `unsettled-commit`:

```sh
python3 scripts/rc_release.py verify-upgrade-inputs \
  --upgrade-inputs "$PLAN/upgrade-inputs.json" --stable-bundle "$STABLE_BUNDLE" --candidate-bundle "$CANDIDATE_BUNDLE"
cargo build --locked -p convergence-campaign-runner --bin cgka-conformance-relay
python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install websockets==15.0.1 nostr-sdk==0.44.0
RUST_MIN_STACK=4194304 "$VENV/bin/python" scripts/rc-upgrade/run.py \
  --stable-bundle "$STABLE_BUNDLE" --candidate-bundle "$CANDIDATE_BUNDLE" \
  --stable-sha "$STABLE_SHA" --candidate-sha "$CANDIDATE_SHA" \
  --relay-bin target/debug/cgka-conformance-relay --evidence "$EVIDENCE" --case owed-welcome
```

Use the two SHAs from `upgrade-inputs.json` and a new path for `$EVIDENCE`. Omit `--case` to run every case and
control. A filtered result cannot authorize publication. The workflow uploads only the sanitized verdict.

### One-click Stable promotion

Once an RC (`0.X.Y-rc.N`) has been validated in staging clients, promote it directly to a formal Stable cohort without
manual version-bump PRs or redundant test/simulator/hardening re-runs:

```sh
just promote-rc 0.20.0-rc.1
# Override patch <-> minor ONLY for a verified classifier false positive (never downgrade a real breaking API or migration change):
just promote-rc 0.20.0-rc.1 0.19.1
# Rehearse metadata stamping and zero-compile gates without pushing:
just promote-rc 0.20.0-rc.1 "" true
```

`.github/workflows/promote-release.yml` (`scripts/promote_release.py`):

1. Preflights `secrets.RELEASE_TOKEN` (required for live promotions to publish ruleset-protected formal tags and trigger
   `Required CI` on the follow-up sync PR), verifies the named RC in `rc-meta`, and confirms both immutable RC
   pre-releases point at the same `source_sha` reachable from `origin/master`.
2. Checks out that exact `source_sha`, stamps `Cargo.toml`, `Cargo.lock`, vector `conformance_version`, folded
   `CHANGELOG.md`s, and finalized `docs/release/<v>.md` and `docs/integration/<v>.md`, then enforces a
   fail-closed metadata-only diff guard (`verify-metadata-diff`) and runs the zero-compile release gates.
3. Builds final `MarmotKit` and `Marmot C` Stable bundles in parallel from the signed `release/v<v>` commit
   (skipping workspace tests, simulators, Tamarin, and hardening already proven by the RC).
4. Publishes `v<v> - MDK` (`Latest`) and both Stable track releases via `secrets.RELEASE_TOKEN`, commits
   `rc-meta:stable/latest.json` with a GitHub-signed commit via `GITHUB_TOKEN`, validates the published iOS and macOS
   SwiftPM consumers against `marmotkit-v<v>`, and opens a signed three-way docs/changelog/next-dev sync PR back to
   `master`.

Each release artifact should include a manifest recording the source commit, workspace version, release tag, artifact
version, `Cargo.lock` hash when relevant, toolchain version, and package contents. Add explicit protocol or ABI fields
to manifests when downstream compatibility depends on more than the workspace version.

## Release documentation

Starting with **0.10.2**, each release has two companion documents:

- `docs/release/<version>.md`: concise highlights, essential compatibility warnings
  and artifact pointers. Keep it readable as release notes; link to the integration guide.
- `docs/integration/<version>.md`: a detailed, source-verified upgrade guide from the
  preceding supported release. Use the [template](docs/integration/TEMPLATE.md) and
  update the [integration index](docs/integration/README.md).

The binding [README](crates/marmot-uniffi/README.md) is the current conceptual integration
reference; its [method inventory](crates/marmot-uniffi/API-GUIDE.md) and the
[C symbol inventory](crates/marmot-c/API-GUIDE.md) must match the release source.
These current references and versioned guides serve different purposes: avoid copying
an entire current reference into every release note.

Before the release commit:

1. Compare the prior source/binding tag with the intended source. Inventory exported
   constructors/methods/callbacks, changed records/enums/errors, defaults, migrations,
   ownership/cancellation behavior, feature flags and distribution requirements.
   Audit runtime behavior as well as signature changes; an unchanged method can now
   start network work or acquire storage by default.
2. Explain required upgrade steps, default behavior changes, optional feature adoption,
   and fixes received automatically as distinct categories. State what already existed,
   what remains future work, and which older methods remain supported. Never imply
   formal deprecation/removal simply because a newer screen API is preferred.
3. For each new/changed client contract, include purpose, call sequence, inputs/outputs,
   state/error handling, local versus network work, threading, cancellation/lifetime,
   bounds/paging, privacy/localization and storage implications where relevant. Include
   Swift/Kotlin examples and C/raw-FFI ownership/layout differences. Explain Rust-host
   implications for runtime changes. A patch with no client action should say so with
   the comparison evidence rather than omit its guide.
4. Specify concrete client acceptance checks: compile actual matched artifacts, exercise
   upgrade/reopen, offline/cold start, foreground/background, cancellation, deletion/expiry,
   and representative device/memory workloads affected by the change. Report evidence
   by stage: source, host smoke, packaged artifact, consuming app, real device. Do not
   call a release adopted merely because binding generation passed.
5. Link notes → guide → notes; update the index and relevant binding README/AGENTS when
   the integration contract or preferred API changes. Link the previous guide for skipped
   upgrades. Keep known limitations and unresolved release blockers explicit.
   Stable RC promotion appends a Rust line-count table to the notes automatically.
   For a manual release, append the output of `just rust-lines <source-commit> <previous-release-tag>`.
   The command counts committed `.rs` lines per package under `crates/` and historical `integrations/`.
   It separates test files and other files by path; inline tests in other files are not counted as test-file lines.
   The table is informational and does not impose a line budget.
6. Run `just binding-docs-gate`, verify local Markdown links and source signatures,
   review examples against generated sources, then run the normal release preflight.
   The gate checks that each export has a guide entry and generates signatures and source links.
   Review prose, DTO compatibility, and platform adoption separately.

Publish pointers to **both documents** in the MDK, MarmotKit, and C GitHub Release bodies. Existing auto-generated notes/workflow bodies do not
replace this editorial step: preserve their asset/checksum guidance when adding links.
Before publication, verify links against their actual target revision. Normally use the
immutable `v<version>` source tag, since the documents are in the release commit.

The first 0.10.2 integration guide is an explicit post-tag documentation supplement.
For it, use the merged **documentation commit SHA** in the guide URL; `v0.10.2` does
not contain the new file. Do not repoint a tag or replace immutable artifacts to add a
guide. A later guide correction likewise records its scope and uses a documented
supplement link; do not silently rewrite the source/binary provenance.

## Preflight For Any Release

### Initial release PR

Keep the initial release PR limited to version fields, workspace package versions in `Cargo.lock`, vector
`conformance_version` values, changelogs, release/integration documentation, README/install version pins, and other
release metadata. Fold the unreleased changelog fragments in first, then run only the preflight. It and
`just release-all` both fail while any fragment is left. A fragment that merges after the release PR stops
`release-all`; open a follow-up PR that runs `just changelog-release <version>` again, which adds it to that version.
The fold reads the changelogs and fragments HEAD holds, so commit first; it refuses uncommitted edits it would
overwrite, and an interrupted fold can simply be run again with the same `--date`. Once any track's tag for the version
exists, the fold refuses it:

```sh
just changelog-release <version>
just release-pr-preflight <version>
```

This deliberately checks the release version, companion-document linkage, installer guidance, diff whitespace, tag
availability, and coordinator inputs without compiling, testing, benchmarking, generating binding bundles, or building
artifacts. Open the PR immediately after it passes, add the `ci:full` label (since default team PR CI is a static gate
with no Rust compilation), re-run all jobs if the initial run already started before the label was added, and confirm
the full CI matrix passed on the current head before merging. Do not run `just fast-ci`, `just test`, `just ci`,
Tamarin, benchmarks, binding bundle builds, or artifact builds first.

If release preparation exposes an implementation or workflow defect, stop and fix it in a separate PR with the normal
targeted verification; do not turn the release-metadata PR into a code/test repair branch. After the metadata PR merges
and required CI succeeds, start the actual cohort build with `just release-all <version>`.

### Final release readiness

Start from a clean checkout at the commit you intend to release:

```sh
git status --short --branch
git fetch origin
```

Check release notes and guide coverage before tagging. The source-only preflight checks the
UniFFI guide. `just binding-docs-gate` also generates the C header and checks the C guide:

```sh
release_version="$(python3 -c 'import pathlib,tomllib; print(tomllib.loads(pathlib.Path("Cargo.toml").read_text())["workspace"]["package"]["version"])')"
sed -n '1,120p' crates/cli/CHANGELOG.md
python3 scripts/check_binding_docs.py --release-version "$release_version"
just binding-docs-gate
```

The versioned check requires both `docs/release/$release_version.md` and
`docs/integration/$release_version.md` from 0.10.2 onward and verifies their reciprocal
links. It also rejects a supplied version that differs from the workspace. The full-cohort
release coordinator runs this check before any tag/release mutation, including dry runs.
Before creating tags, the coordinator also generates the C header with cbindgen 0.29.4
and checks both binding guides at the exact release commit. Dry runs stay source-only.
These checks verify links and export coverage, not the accuracy of the prose.

Required GitHub CI on the exact release commit is the authoritative workspace check. Do not repeat that matrix locally
after the initial release PR merges. If the intended release commit was changed after CI, or required CI did not cover
the relevant surface, run the missing checks before tagging:

```sh
just fmt-check
just check
just clippy
just binding-docs-gate
just test
```

Run the formal model when the release includes protocol, engine, convergence, vector, or Tamarin-facing changes:

```sh
just tamarin
```

Run focused binding checks before any MarmotKit release:

```sh
cargo test -p marmot-uniffi
```

If app-facing bindings changed, also build the local bundles before tagging when the needed host toolchains are
available:

```sh
./crates/marmot-uniffi/xcframework.sh
./crates/marmot-uniffi/kotlin-bindings.sh
```

The binding build scripts source `crates/marmot-uniffi/marmotkit-endpoints.env` from the workflow builder checkout so
production MarmotKit artifacts embed one platform-consistent set of public OTLP and analytics route defaults. The
canonical Rust release profile comes from that builder checkout as well; API-coupled inputs such as the Cargo
workspace, UniFFI configuration, and Kotlin support files come from the packaged source checkout. Override
`MARMOT_RELAY_TELEMETRY_OTLP_ENDPOINT` in the environment only for staging or local collector builds. Bearer tokens are not compiled into MarmotKit; apps supply them at runtime.

The GitHub workflow repeats the release builds on clean runners. Local builds catch drift earlier.

## Storage-Format Changes

For a release that adds a `storage-sqlite` migration or changes an opaque
storage artifact:

1. Link the format definition and compatibility evidence from
   `docs/marmot-architecture/storage-format-v2.md` in the release notes.
2. Verify an older fixture opens and upgrades once, a current fixture reopens
   without rewriting, and the prior binary refuses the new migration before
   reading or writing account tables. The current migration runner's downgrade
   guard must remain a typed `StorageError::UnsupportedSchemaVersion`; a pinned
   previously shipped binary may retain its older error wrapper, but it must
   still refuse before application-table access.
3. Run crash/failure-injection tests at every multi-row transformation or
   artifact replacement boundary. Schema migrations are transactional;
   background promotion work must additionally be row-idempotent and bounded.
4. State explicitly that downgrade across the migration is unsupported. The
   remedies are to re-upgrade or restore a pre-upgrade account database/export;
   never advise manually removing migration rows.
5. Recommend a pre-upgrade backup/export for the migration-47 cohort. Although
   it preserves legacy row bytes and defers per-row format promotion, its
   transactional table rebuild physically copies the complete message history.
   Before promoting the release cohort, capture the stable `MDK_BENCH` output
   from a representative large-account run:

   ```sh
   MDK_STORAGE_OPS_ROWS=2048 just bench-storage-upgrade
   ```

   The 2026-09-01 baseline used 2,048 rows and peaked at 4.01 times the starting
   database footprint, needing 3.01 times that footprint as additional
   temporary space. Migration took 4,676 ms, gradual promotion took 4,584 ms,
   and the slowest 32-row promotion batch took 92 ms. Release notes should
   require at least 3.25 times the account database size free before upgrade
   and explain that the estimate must be refreshed if the format or journal
   policy changes.
6. Do not run `VACUUM` during automatic account open. If page reclamation is
   useful, expose it as explicit keyed-connection maintenance and report its
   expected duration and temporary free-space requirement.
7. Ship the change as one synchronized cohort via `just release-all <version>`
   so MDK, `wn`/`wnd`, and MarmotKit agree on the database boundary. Call out
   migration 47, unsupported downgrade, the backup remedy, and gradual
   post-readiness promotion in every applicable release note. Workspace and
   package version changes remain a separate manual release operation.

Storage migrations do not require a workspace version bump during feature
development. The eventual release version remains a manual release operation.

Before pushing, run `cargo test -p storage-sqlite` and the fixture and
failure-injection checks above on top of the root `AGENTS.md` pre-push steps.
GitHub CI runs the tests of every crate that depends on `storage-sqlite`.

## Whole-Workspace Release

Use this for a versioned MDK source/library release.

1. Update the workspace version in `Cargo.toml`.
2. Run `just changelog-release <version>` to fold every `changelog.d/` fragment into its `CHANGELOG.md` under the
   version heading; it deletes the fragments it folds.
3. Update the current binding reference and both versioned documents using [Release documentation](#release-documentation).
4. Run the preflight checks above.
5. Create an annotated tag:

   ```sh
   git tag -a v0.9.0 -m "mdk v0.9.0"
   git push origin v0.9.0
   ```

6. Create or update the GitHub Release for `v0.9.0` on the MDK repo releases page.
7. Include release notes naming the source commit, major user-visible changes and migration notes, plus verified links to the concise notes and detailed integration guide. Preserve generated asset/checksum instructions.

Until a dedicated whole-workspace release workflow exists, the whole-workspace GitHub Release is a source release. The
GitHub-generated source archives are the downloadable artifacts.

## MarmotKit Binding Release

Use this when app repos need pinned generated bindings instead of a local MDK checkout.

The workflow lives at:

```text
.github/workflows/bindings.yaml
```

It runs when a tag matching `marmotkit-v*` is pushed. The workflow validates version-like tags such as
`marmotkit-v0.9.0`, builds the iOS, macOS, and Android binding bundles, and creates the matching immutable GitHub
Release. It can also be dispatched with a full commit SHA reachable from `master` to create an immutable iOS, macOS,
and Android snapshot. The [daily RC workflow](#daily-release-candidates) and [promotion workflow](#one-click-stable-promotion) call it to
stage each RC or promoted Stable MarmotKit draft.

### Parallel builds and build-only rehearsals

The binding workflow builds Kotlin generation and all four Android ABIs in
independent jobs. Apple builds generate Swift once and compile the iOS device,
iOS simulator and macOS slices independently, with at most three Apple build
jobs running at once per workflow. Assembly jobs download inputs from their own
workflow run, preserve the existing bundle names/layouts and perform the existing
SwiftPM and app/archive privacy checks. Bundle agreement checks run before
publication, including matching Swift hashes, source/builder SHAs and checksums.
Swift is generated once: its cross-platform hash agreement checks transfer and
packaging, not independent regeneration. Each input carries observed compiler
provenance; assembly verifies agreement before using those values in manifests.
Artifact downloads fail on digest mismatch, and Android transfers preserve the
producer's ABI directories.

To measure a workflow change without publishing, dispatch its branch with
`build_only=true` and an exact source SHA:

```sh
gh workflow run bindings.yaml --ref codex/parallel-binding-builds \
  -f source_sha="$(git rev-parse HEAD)" -f build_only=true
```

Replace the example branch with the branch containing the workflow being tested.
This builds and validates workflow artifacts but creates no release or tag and
skips the published-URL consumer checks. Download the three final platform
artifacts from that run for inspection. Per-input compiler timing reports are
also uploaded; use job start times and durations to distinguish runner waiting
from compilation. A successful rehearsal is packaged-artifact evidence, not
publication or downstream app adoption.

Publishing dispatches still require the workflow and source ancestry on `master`.
Build-only dispatches from a development branch may build that branch's source.
Dispatching from `master` still requires source ancestry on `master`, including
build-only runs, so the `master` workflow builds only `master` source. Inputs build
without a Cargo cache, from a clean target directory; the repository's cache
budget is described in `.github/workflows/ci.yml`.

Avoid overlapping snapshot rehearsals and cohort releases when macOS capacity is
limited. The three-job Apple bound is per workflow, not an organization-wide
reservation; separate workflows and repositories can still compete for runners.
In cold rehearsal 35506538221, this cap queued the fourth Apple input for roughly
12 minutes; raising it to four trades that delay for one fewer slot for WN Agent.
Local no-argument scripts also use `--locked` for reproducibility and `--timings`
to write compiler reports under `target/cargo-timings/`. Refresh a stale lockfile
before building bindings.
The release coordinator already starts MarmotKit and Marmot C before
waiting, so its sequential watch commands do not serialize the builds.

Create the tag:

```sh
git tag -a marmotkit-v0.9.0 -m "MarmotKit v0.9.0"
git push origin marmotkit-v0.9.0
```

For releases that should include the matching MDK source and Marmot C tracks, prefer `just release-all 0.9.3` or
`just release-all-draft 0.9.3`.

The release job creates these assets:

- `MarmotKitFFI-<version>.xcframework.zip` (iOS)
- `MarmotKitFFI-<version>.xcframework.zip.sha256`
- `MarmotKitFFI-<version>.xcframework.zip.swiftpm-checksum`
- `marmotkit-ios-<version>.manifest.json`
- `marmotkit-ios-<version>.checksums.txt`
- `marmotkit-ios-<version>.zip`
- `marmotkit-ios-<version>.zip.sha256`
- `PrivacyInfo-ios-<version>.xcprivacy` (SDK privacy resource for the Swift wrapper)
- `PrivacyInfo-ios-<version>.xcprivacy.sha256`
- `MarmotKitFFI-macos-<version>.xcframework.zip` (macOS, Apple Silicon)
- `MarmotKitFFI-macos-<version>.xcframework.zip.sha256`
- `MarmotKitFFI-macos-<version>.xcframework.zip.swiftpm-checksum`
- `marmotkit-macos-<version>.manifest.json`
- `marmotkit-macos-<version>.checksums.txt`
- `marmotkit-macos-<version>.zip`
- `marmotkit-macos-<version>.zip.sha256`
- `PrivacyInfo-macos-<version>.xcprivacy` (SDK privacy resource for the Swift wrapper)
- `PrivacyInfo-macos-<version>.xcprivacy.sha256`
- `MarmotKit-<version>.swift` (shared by iOS and macOS)
- `marmotkit-android-<version>.zip`
- `marmotkit-android-<version>.zip.sha256`

The generated Swift binding is platform-independent, so it is published exactly once, by the iOS job. There is no
`MarmotKit-macos-<version>.swift`; macOS consumers use the same `MarmotKit-<version>.swift` from the same release.
Publishing fails if the iOS and macOS jobs ever generate different Swift from one source SHA.

Snapshot assets use `snapshot-<full-sha>` in place of `<version>` and are published under the exact
`marmotkit-snapshot-<full-sha>` release tag. The binary-only ZIP contains `MarmotKit.xcframework` at its archive root
for SwiftPM. Android snapshots publish `marmotkit-android-snapshot-<full-sha>.zip` and its sibling `.sha256` under the
same release tag. See `crates/marmot-uniffi/DISTRIBUTION.md` for exact URLs and consumer examples.

The `marmotkit-ios-<version>.zip` contains:

- `MarmotKit.xcframework`
- `MarmotKit.swift`
- `PrivacyInfo.xcprivacy`
- `manifest.json`

The `marmotkit-macos-<version>.zip` contains:

- `MarmotKit.xcframework`
- `MarmotKit.swift`
- `PrivacyInfo.xcprivacy`
- `manifest.json`

Apple binary-target ZIPs now contain raw static-library slices. Publish the matching privacy asset and its checksum
with each platform's assets; platform manifests use `distribution: static-library-and-privacy-v1`. No additional complete
Swift package ZIP is published. Consumers must update their wrapper's privacy resource declaration as well as the
binary and Swift inputs. Merely changing the binary URL loses SDK privacy delivery. See the
[consumer migration guide](crates/marmot-uniffi/DISTRIBUTION.md#apple-privacy-migration).

The Android zip contains:

- `kotlin/dev/ipf/marmotkit/marmot_uniffi.kt`
- `kotlin/dev/ipf/marmotkit/MarmotAndroid.kt`
- `kotlin/io/crates/keyring/Keyring.kt`
- `jniLibs/<abi>/libmarmot_uniffi.so` for `arm64-v8a`, `armeabi-v7a`, `x86`, and `x86_64`
- `android-elf.json`
- `manifest.json`

`arm64-v8a` and `x86_64` are linked with 16 KB ELF load-segment alignment on the final library invocation, which
leaves configured Cargo rustflags in place. `armeabi-v7a` and `x86` keep the NDK
default page size. The ABI list is unchanged. `android-elf.json` records each library's SHA-256 and observed
`PT_LOAD` alignments from the packaged bytes. `manifest.json` keeps the existing ordered `contents` array and adds
`elf_validation` pointing at that report. App-bundle ZIP alignment does not change those ELF segments. The
exact-head candidate workflow validates the same report before it publishes a non-release ZIP and keeps the report
with that run's diagnostics. A reviewed release still publishes the immutable artifact through the existing formal
or full-SHA snapshot flow; do not treat a green packaging check as a version selection or as Play Console
readback.

Each manifest records the release identifier, exact source commit, workflow builder commit, workspace version,
`Cargo.lock` hash, and Rust toolchain versions. Apple manifests also record enabled features, targets, deployment
target, effective release profile, and artifact hashes. App repos must pin an exact tag, update generated source and
native libraries together, and verify the ordinary SHA-256 (plus SwiftPM checksum for Apple binaries). Existing
release assets and snapshot tags are never overwritten.

Before an Apple release, review the [MarmotKit privacy audit](crates/marmot-uniffi/apple-privacy/README.md),
resolve its required-reason/signing questions, and pass both consuming-app archive resource gates.
A successful binary link alone is insufficient.

## App Repo Consumption

App repos should pin an exact formal MarmotKit tag or SHA-addressed snapshot, verify its published checksums, and stage
the generated source and native libraries into ignored build inputs or another repository-approved generated-artifact
location. Never mix generated source and native libraries from different release identifiers. A
[daily release candidate](#daily-release-candidates) is fine for staging and test builds, but it is deleted after 30
days, so never ship one.

Apple SwiftPM consumers can retain the remote binary target and stage the matching generated Swift and privacy file
in its existing wrapper target. Rename the privacy asset to `PrivacyInfo.xcprivacy`, declare
`resources: [.copy("PrivacyInfo.xcprivacy")]`, and assign the wrapper product to every consuming app/extension.
The two staged sources are:

```text
Sources/MarmotKit/MarmotKit.swift
Sources/MarmotKit/PrivacyInfo.xcprivacy
```

Android expects the staged equivalent of:

```text
app/src/main/java/dev/ipf/marmotkit/marmot_uniffi.kt
app/src/main/java/dev/ipf/marmotkit/MarmotAndroid.kt
app/src/main/java/io/crates/keyring/Keyring.kt
app/src/main/jniLibs/<abi>/libmarmot_uniffi.so
```

After updating an app repo, run that app's normal compile and smoke checks. Binding generation passing in MDK
does not prove the app has adapted to every public API change.

## CLI And Homebrew Release

The CLI package is `wn-cli`; the installed binaries are:

- `wn`
- `wnd`

Before a CLI release, run:

```sh
cargo test -p wn-cli
cargo test -p marmot-app
```

Then smoke-test installed binaries from the release commit:

```sh
install_root="$(mktemp -d)"
MDK_REQUIRE_PINNED_CONVERGENCE_POLICY=1 \
  cargo install --path crates/cli --locked --bins --root "$install_root" --force
"$install_root/bin/wn" --help
"$install_root/bin/wnd" --help
release_smoke_relay="${WN_RELEASE_SMOKE_RELAY:?set WN_RELEASE_SMOKE_RELAY to a disposable test relay}"
WN_HOME="$(mktemp -d)" WN_SECRET_STORE=file "$install_root/bin/wn" account create \
  --bootstrap-relays "$release_smoke_relay" \
  --default-relays "$release_smoke_relay" \
  --publish-missing-relay-lists
```

Homebrew release notes live in:

```text
docs/release/wn-homebrew.md
```

Use that checklist when updating `marmot-protocol/homebrew-tap`.

## Correcting A Release

If a tag points at the wrong commit and nobody should consume it, delete and recreate the tag before downstream repos or
testers pin it:

```sh
git tag -d marmotc-v0.9.0
git push origin :refs/tags/marmotc-v0.9.0
git tag -a marmotc-v0.9.0 -m "Marmot C v0.9.0"
git push origin marmotc-v0.9.0
```

If a release has already been consumed, create a new patch version instead.

The MarmotKit release job uploads and verifies assets while the release is still a draft, then publishes it. A failed
pre-publication run may be retried: the workflow deletes only its incomplete draft and starts again. If remote URL,
size, digest, SwiftPM checksum, or consumer validation fails after publication, do not replace the immutable assets.
Publish a new formal patch version or snapshot source SHA instead. Deleting an immutable release does not make its tag
name reusable.

## Current Limits

- The workspace is not published to crates.io.
- Point releases from `release/X.Y` branches need coordinator and workflow support for non-master release commits.
- The whole-workspace release is tag- and source-archive-based.
- MarmotKit publishes SwiftPM binary-target ZIPs and separate Swift/privacy assets, but no remote version-resolved
  Swift wrapper package repository or Maven package. Hosts must synchronize the matching inputs and own resource wiring.
- Android consumers still need the UniFFI Kotlin runtime dependencies required by the generated Kotlin file.
