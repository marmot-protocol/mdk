---
title: "App Core Boundary"
created: 2026-05-15
updated: 2026-12-19
tags: [marmot, app-core, android, swift, cli]
status: overview
---

# App Core Boundary

MDK is the shared product runtime for White Noise Android, iOS, macOS and the
`wn` CLI. Host apps render its state and integrate platform services.
Shared product policy and protocol state must remain behind the app-core API.

## Host-app boundary

Each host is a **minimal display and platform layer**:

| Owner | Responsibilities |
| --- | --- |
| MDK runtime/bindings | Protocol, account/group/message rules, validation/parsing, persistence, durable drafts, queries/projections, unread/delivery state, retention, relay/media operations, retry/recovery and shared diagnostics/consent |
| Host UI | Rendering, navigation, accessibility, formatting, transient editing/optimistic display and subscription lifecycle |
| Platform adapters | Permissions, notifications/background execution, file pickers/sharing, device/network signals and secure-store/external-signer access |

Adapters supply platform inputs; MDK applies shared rules and owns outcomes.
Do not add a host database/cache of protocol records or projections to hide slow
reads: improve MDK queries/indexes/bindings and keep blocking calls off the UI thread.
Existing compatibility adapters remain until native release and adoption are validated.

Implement, review and test missing shared capabilities in MDK first where possible;
expose them through bindings and link the prerequisite in the host PR. Adopt a
published, immutable MarmotKit artifact and validate compatibility. Never fork
generated bindings or fill gaps with client business logic; keep API references
and affected host agent guidance aligned.

Links, attachments and fetches from other people follow
[Hostile Content](hostile-content.md): MDK computes the link, attachment and
fetch verdicts, and each host enforces them with platform mechanisms and the
shared confirmations.

Account relay health diagnostics, NIP-11 advisories, dismissal/snooze state, and
consent-gated relay list repairs follow
[Account Relay Health](../account-relay-health.md): MDK owns measurement,
thresholds, persistence, and repair proposals, and each host owns rendering,
localization, and confirmation UI.

## Ownership

`crates/cgka-engine` owns MLS and Marmot group state: create, invite, remove, SelfRemove, app messages, group data,
publish-before-apply, convergence, and group events.

`crates/marmot-session` owns one account-device session over encrypted SQLite engine state and the runtime over it.
The session turns engine results into session effects and keeps engine storage behind a small account-device API. The
runtime owns session opening, transport activation, routing policy, KeyPackage publication, and publish confirmation or
rollback.

`crates/marmot-account` owns account identity: account records, setup journals, and signing-key storage.

`crates/marmot-app` owns app-core integration: account projections, the lifecycle of the account-private and shared
directory caches (the directory logic itself is `crates/nostr-directory`), relay-list setup, the dev/test gate for
loopback relay endpoints, group/message records, and the long-running `MarmotAppRuntime`, the runtime API app surfaces
use. It runs the Nostr relay plane, `crates/transport-nostr`, as a shared service. Each account's state is a
crate-private writer, `AppClient`, owned by that account's worker; see
[Marmot App Runtime Shape](marmot-app-runtime.md#shape).

`crates/cli` owns commands and output. Its JSON envelope is intentionally stable enough for scripts and harnesses, but
Swift and other host apps should prefer app-core bindings over shelling out to the CLI.

## Stable App Concepts

The current app-core concepts are:

- **Account home:** a platform user-data directory containing account records, per-account databases and a shared
  store.
- **Secret store:** platform keychain by default, with a file-backed development store for deterministic tests.
- **Per-account session DB:** one SQLCipher-backed durable database per Marmot account-device identity. It contains
  OpenMLS/Marmot state and the operational app projections needed to preserve groups, messages, delivery state, and
  recovery obligations.
- **Per-account directory cache:** an encrypted account-private directory/search view containing local-account links,
  discovery provenance, profiles, follows, relay lists, KeyPackages, and bounded web-of-trust search state.
- **Shared store:** an installation-wide public-directory mirror stripped of account-private provenance, plus durable
  installation-wide telemetry/audit preferences and the telemetry installation id.
- **App runtime:** the long-running multi-account owner of account workers, relay subscriptions, projections, typed
  event streams, and storage lifecycle.

## Local SQLite Layout

For `N` active signing accounts whose stores have been opened, the current layout has up to `2N + 1` SQLite files: an
authoritative SQLCipher `session.sqlite` and a derived SQLCipher `app-cache.sqlite3` per account, plus the
installation-wide `shared.sqlite3` public-directory and settings store.

All three categories have independent numbered migration histories: `cgka_schema_migrations`,
`app_cache_schema_migrations`, and `shared_schema_migrations`. Their authority, reconciliation, durability and
legacy-import contracts are detailed in [App SQLite Storage Boundaries](../further-context/app-sqlite-storage-boundaries.md).

## CLI Contract

`wn --json` always returns:

```json
{"ok": true, "result": {}}
```

or:

```json
{"ok": false, "error": {"code": "stable_snake_case", "message": "human readable"}}
```

Error objects may include fields such as `account`, `group_id`, `missing`, `relay_lists`, or `repair` when the caller can
take a concrete next step.

## Archive and Membership

Group membership and local archive state are separate.

When a member is removed from a group, that account keeps its local group projection and message history. The projected
member list should reflect the post-removal group state, but the group is not automatically archived or deleted.

Archiving is a local user decision. An archived group can be hidden from normal lists while remaining available by id for
history, members, and messages.

## Native Host Integration

Android and Apple apps should use the `marmot-app` runtime bindings rather than the CLI text layer:

- open an account home;
- create/import accounts;
- inspect and repair relay-list setup;
- publish/fetch KeyPackages;
- refresh directory entries;
- start and retain an app runtime;
- call group, message, membership, archive, and sync methods;
- render app projection records.

The CLI remains valuable because it is the quickest way to exercise those same APIs and keep the first app surface honest.
