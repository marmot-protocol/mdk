---
title: "Account Relay Health — Host Integration and UX Contract"
created: 2026-12-19
updated: 2026-12-26
tags: [marmot, relays, relay-health, nip-11, app-core, ios, macos, android, cli]
status: contract
---

# Account Relay Health — Host Integration and UX Contract

Cross-app integration and UX contract for account-owned relay health, NIP-11 advisories, warning dismissal/snooze, and
consent-gated 1-tap repair across White Noise iOS, White Noise macOS, White Noise Android, and the `wn` CLI.

This document specifies the account-relay health contract delivered under
[mdk#4637](https://github.com/marmot-protocol/mdk/issues/4637). All account-relay milestones (`#4640`, `#4641`, `#4645`,
`#4652`, `#4682`, `#4688`, and the NIP-11 projection/warming/repair integration) are implemented on `master`, so all
four hosts and MDK bindings share one behavioral contract.

Scope: v1 covers **account-owned relay lists** — Inbox (kind `10050`) and NIP-65 general read/write (kind `10002`).
Group routing relays are pinned to deployment-operated relays today and will adopt a companion group-scoped health
contract later.

---

## 1. Boundary and Ownership

Per [App Core Boundary](overview/app-core-boundary.md#host-app-boundary), MDK is the single source of truth for relay
health policy, persistence, thresholds, and repair calculation. Each host is a display, localization, and consent
layer.

| Responsibility | Owner | Notes |
| --- | --- | --- |
| Dial policy classification (`Allowed`, `Retired`, `Invalid`, `Unsafe`) | MDK (`transport-nostr`) | Uses `RelaySafetyPolicy` and the centralized retired-relay denylist. |
| Live socket connection status (`account_relay_liveness`) | MDK (`marmot-app`) | Connection state only; never proves inbox delivery or relay policy acceptance. |
| Isolated inbox probes & NIP-65 reachability probes (on `master`) | MDK (`marmot-app`) | Short-lived isolated `ScopedDirectoryClient` per relay; never mutates live pools or telemetry. |
| NIP-11 fetch, sanitization, and runtime-learned limits | MDK (`marmot-app`, `storage-sqlite`) | Dial-safety pinned HTTPS GET (`Accept: application/nostr+json`), 64 KiB cap, no redirects. |
| Persistence split (`shared.sqlite3` vs. `app-cache.sqlite3`) | MDK (`storage-sqlite`) | Public relay metadata in `shared.sqlite3`; account-private checks and snoozes in `app-cache.sqlite3`. |
| Thresholds, ≥ 12h hysteresis, offline-device rule, `local_signing` guard | MDK (`marmot-app`) | Hosts never hardcode counts, byte floors, PoW limits, or outage durations. |
| Warning prioritization, `announced()` debouncing, dismissal/snooze state | MDK (`marmot-app`) | Computes `active_highest_severity` and fires `RelayHealthChanged` only on meaningful transitions. |
| Consent-gated repair proposals and lossless tag-preserving publication | MDK (`marmot-app`) | Never mutates or republishes kind `10050` / `10002` without explicit confirmation. |
| Rendering (banners, settings cards/badges, per-relay rows, CLI output) | Host (iOS, macOS, Android, `wn`) | Driven strictly by `active_highest_severity` and typed fields. |
| Localization, pluralization, unit and relative-time formatting | Host | Interpolates MDK-supplied `observed_value` / `recommended_value` and Unix timestamps. |
| Confirmation sheet UX and explicit user consent | Host | Displays before/after diff from `RelayRepairProposal` before calling `apply_relay_repair`. |
| Subscription lifecycle, screen refresh, and explicit manual check trigger | Host | Subscribes to `RelayHealthChanged` and `subscribe_relay_liveness`; keeps blocking reads off UI threads. |

### Storage Boundaries

MDK stores relay health data in two distinct SQLite databases per
[App SQLite Storage Boundaries](further-context/app-sqlite-storage-boundaries.md):

- **`shared.sqlite3` (`relay_nip11_cache`, migration v8 — on `master`):** Installation-wide cache of strictly public
  NIP-11 relay capability documents and runtime-learned limits (`learned_max_event_bytes`,
  `learned_min_pow_difficulty`). Bounded to `512` relays (`RELAY_NIP11_CACHE_MAX_ENTRIES`), with zero account-private
  provenance. `Debug` implementations redact `relay_url`, `name`, `software`, and `version`.
- **`app-cache.sqlite3` (per-account SQLCipher DB — on `master`):** Account-private relay health observations
  (`last_healthy_unix`, `unhealthy_since_unix`, `consecutive_failures`, last `CheckRecord`) and per-account warning
  dismissal/snooze records (`relay_health_observations` and `relay_warning_dismissals`, migration v7). Keeping these in
  the encrypted per-account cache ensures one account's relay set, check history, and dismissals never leak into
  `shared.sqlite3` or to sibling accounts on the same installation.

### Measurement Invariants Owned by MDK

1. **Offline-device rule and online corroboration (on `master`):** A check run that reaches zero relays establishes
   nothing and mutates neither row states nor failure streaks. A relay's `Unreachable` or `TimedOut` outcome counts as a
   **corroborated failure** only when MDK has positive evidence that this device is online during the same check window:
   a reachability run combines the account's allowed Inbox and NIP-65 relays and — whenever none of them answers —
   checks an independent reference: either a relay already confirmed `Connected` in `account_relay_liveness` during the
   same window or a bounded probe to up to 4 of the deployment's policy-allowed default relays (deduplicated against the
   account's lists; reference-only relays never appear in `rows` or raise account warnings; notably `RateLimited` proves
   the device is online while `LocalBusy` does not). If no independent reference is configured (for example a neutral
   deployment with no defaults and no other answering relay), MDK conservatively treats the device as potentially
   offline and records no failure, so `AllInboxRelaysUnreachable` and single-relay outages require online corroboration
   and never fire falsely offline.
2. **≥ 12-hour unreachability hysteresis and check cadence (on `master`):** Transient outages stay
   `RelayHealthState::Suspected` (rendered inline as "Could not verify") and emit zero warnings. A relay raises a
   persistent-unreachability warning only once **both** hold across restarts:
   - elapsed unhealthy duration `now_unix - unhealthy_since_unix >= 43_200` (12-hour minimum), **and**
   - `consecutive_failures >= 2` corroborated failed checks (each satisfying the offline-device rule).
   Any single healthy answer immediately resets `unhealthy_since_unix = None`, resets `consecutive_failures = 0`, and
   updates `last_healthy_unix`.

   *Check cadence:* The account worker runs one automatic check per worker start/reconnect (when `local_signing == true`),
   manual checks on `check_account_relays`, and a bounded periodic reachability check (target interval: 6 hours with
   deterministic 0–30 minute jitter, subject to OS foreground and background execution limits — MDK never assumes
   indefinite mobile background execution). Because reachability-only probes do not require NIP-42 AUTH signing,
   periodic reachability checks run for external-signer accounts without prompting NIP-46 or Amber, while authenticated
   inbox policy checks remain gated by the `local_signing` rule below. The 12-hour threshold is a **minimum** outage
   duration, not a guaranteed detection SLA: actual detection latency depends on when the app runs and has network
   access.
3. **`local_signing` guard (on `master`):** Automatic authenticated inbox checks on account worker startup or
   reconnect run only when the account signs with its own local key (`local_key == true`). For remote or host external
   signers (NIP-46, Amber), MDK never triggers unasked background NIP-42 AUTH prompts; authenticated checks run only on
   explicit user action (`check_account_relays`), and policy refusals (`AuthenticationRequired`, `PaymentRequired`,
   `Restricted`) stay `Suspected` rather than `Failing` because the external signer may have declined or timed out the
   challenge.
4. **Proactive NIP-11 warming bounds (on `master`):** Bounded, non-blocking background NIP-11 warming runs on account
   worker startup, relay-list changes, `check_account_relays`, periodic reachability cycles, and a dedicated
   lifetime-tied capability refresh schedule (~50–55m before the 1-hour document TTL expires, independent of the 6-hour
   reachability timer) via `RelayCapsCache::warm_relays_with_refresh_lead_and_policy` (up to `24` unique policy-allowed
   relays at concurrency `4`, skipping fresh entries and respecting dial-safety timeouts and offline test mode) without
   blocking UI reads. `account_relay_health` itself never dials or waits on the network; one-shot
   `wn relays health --check` awaits one bounded warming pass before snapshotting and shutting down the worker.
5. **Debounced change announcements (on `master`):** `AccountRelayHealth::announced()` strips transient fields
   (`liveness`, `checked_at_unix`, `checking`, `last_healthy_unix`, `unhealthy_since_unix`, `consecutive_failures`,
   elapsed unreachable durations, `dismissed_until_unix`, and transient non-`Available` NIP-11 fetch statuses
   normalized to `Unknown`) so `RelayHealthChanged` fires only when rows, states, faults, capabilities, warnings, or
   dismissal states meaningfully change without flapping on negative-cache expiry.
6. **Privacy-safe diagnostics (on `master`):** Per [Observability](overview/observability.md), relay URLs, NIP-11
   strings, and raw `AccountRelayHealth` DTOs are display data for the account's owner and must never be written to
   logs, crash reports, analytics, or OTLP telemetry.

---

## 2. Severity-to-UI Presentation Contract

Hosts drive all app-level prominence from **`active_highest_severity`** (on `master`: the highest severity among
warnings where `dismissed == false`). `highest_severity` remains the unfiltered maximum across all warnings (including
snoozed ones) for Relay Settings and diagnostics.

### Cross-App Presentation Matrix

| `active_highest_severity` | Main App Surface (iOS / macOS / Android) | Relay Settings Screen | `wn relays health` | Dismissible / Snoozable |
| --- | --- | --- | --- | --- |
| **`Critical`** | Persistent, high-prominence banner on Chats (top of conversation list) until fixed. Primary CTA: **Fix Relays** (opens repair sheet or Relay Settings). | Top critical alert card with primary repair CTA. | Prints `[critical]` warnings first; human summary highlights `severity=critical`. | **No.** MDK rejects snooze requests for `Critical` warnings so a broken inbox cannot be hidden until resolved. |
| **`Warning`** | Dismissible/snoozable banner on Chats (or account header) with primary CTA (**Review & Fix** / **Manage Relays**) and secondary **Dismiss** action calling `dismiss_relay_warning`. | Persistent warning card(s). Snoozed warnings remain visible here in a muted "Snoozed" section/state with an option to fix or un-snooze. | Prints `[warning]` entries (annotated `(snoozed)` when dismissed). | **Yes** (default 14-day snooze). |
| **`Notice`** | **Never** an intrusive app-wide banner. Subtle badge/dot on Settings → Relays only while non-dismissed. | Inline advisory card / hint with optional action and **Dismiss** button. | Prints `[notice]` entries (annotated `(snoozed)` when dismissed). | **Yes** (default 14-day snooze). |
| **`None`** | No banner, no settings alert badge. | Per-relay list only (live liveness + capabilities + any snoozed warnings collapsed/muted). | `warnings: none` (or only snoozed entries if present). | N/A |

### Presentation Rules

1. **Multi-warning banner consolidation:** `warnings` is pre-sorted by MDK from highest to lowest severity with a
   deterministic tie-break within each tier. The Chats banner shows the first non-dismissed warning (optionally with
   `+N more` when multiple active warnings exist) and routes to the guided repair sheet or Relay Settings where every
   warning is visible.
2. **Never key banners off `falls_back_to_defaults`:** `falls_back_to_defaults` is `true` whenever no inbox entry is
   policy-allowed — including `inbox_list == RelayListPresence::Unknown` (for example on a cold start before the cache
   loads), an empty list, or an all-refused list. MDK emits zero warnings for `Unknown` to prevent false alarms; hosts
   must drive banners exclusively from `active_highest_severity` and `warnings`.
3. **Never render `Suspected` as a failure:** `RelayHealthState::Suspected` means MDK could not verify the relay (for
   example a timeout, transient disconnect, or unconfirmed external-signer AUTH). Render it inline on the relay row as
   neutral **"Could not verify"**, never as a failure icon or banner.
4. **Refresh lifecycle:** `RelayHealthChanged` fires only from a running account worker and carries no payload. Read
   `account_relay_health` when an account starts, whenever `RelayHealthChanged` arrives, and when the user opens Relay
   Settings. Call `check_account_relays` only from explicit user action (for example a "Check Relays" button or
   pull-to-refresh) and treat `RelayCheckRunning` as an already-in-progress state rather than an error dialog.
   Subscribe to `subscribe_relay_liveness` separately for live socket indicators (`Connected` / `Connecting` /
   `Offline`).

---

## 3. Complete `RelayWarningKind` Catalog and Copy/Metric Rules

### Metric Interpolation Contract

To prevent thresholds from drifting across four apps, `AccountRelayWarning` carries optional C-ABI-friendly numeric
metrics (on `master`):

- `observed_value: Option<u64>` (C: `bool has_observed_value; uint64_t observed_value;`)
- `recommended_value: Option<u64>` (C: `bool has_recommended_value; uint64_t recommended_value;`)

Rules for hosts:

1. **Never hardcode MDK thresholds in localized copy.** Interpolate `observed_value` and `recommended_value` using the
   unit specified for that `RelayWarningKind` in the catalog below.
2. **Locale-aware formatting:** Format byte limits in human binary units (`KiB` / `MiB`, e.g., `64 KiB`, `128 KiB`,
   `512 KiB`), durations in rounded whole hours or days (e.g., `12 hours`, `2 days`), counts as localized integers, and
   PoW values as integer bit difficulty only in secondary/detail copy.
3. **Null-safe fallback:** When `observed_value` or `recommended_value` is absent (for example in an older binding or a
   non-numeric warning), render the metric-free phrasing rather than substituting `0`.
4. **Tone:** Keep primary user-facing copy helpful, calm, and jargon-light. Avoid exposing raw protocol terms ("kind
   10050", "NIP-11", "NIP-42", "EOSE", "min_pow_difficulty") in banners; surface technical details only inside the
   per-relay detail view or `wn relays health`.

### Warning Catalog (All 14 Kinds)

All inbox warnings require `inbox_list == RelayListPresence::Published`. **"Usable inbox relay"** means an inbox entry
that is policy-allowed, not check-confirmed `Failing`, and (once `#4637` unreachability hysteresis lands) not
persistently unreachable (`>= 12h`, `>= 2` corroborated checks). `Unchecked` and transiently `Suspected` entries count
as usable so an unverified or briefly blipped relay never triggers a `Critical` warning. Within the same severity tier,
MDK sorts warnings in the deterministic priority order listed below.

| `RelayWarningKind` | Status | Severity | Trigger & Hysteresis | `relays` | Metrics (`observed` / `recommended`, unit) | `actions` | Canonical User-Facing Copy Template | Primary Action Label |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `InboxListEmpty` | On `master` | `Critical` | Published inbox list has 0 entries; external senders have nowhere to deliver invitations. | `[]` | None | `AddInboxRelay` | **No invitation relays configured.** Other people cannot send you chat invitations until you add at least one inbox relay. | Add Relays |
| `NoAllowedInboxRelay` | On `master` | `Critical` | Published inbox list is non-empty, and every entry is `NotAllowed` or check-confirmed `Failing` (`local_signing`). | All inbox entries | None | `RemoveInboxRelay`, `AddInboxRelay` | **Your invitation relays aren't working.** None of your listed inbox relays can receive invitations right now. Replace them so people can reach you. | Fix Relays |
| `AllInboxRelaysUnreachable` | On `master` | `Critical` | Published inbox list is non-empty, **zero usable inbox relays remain**, and at least one entry is persistently unreachable/timing out for **≥ 12h** (`>= 43_200s`) across **≥ 2** corroborated checks (relying on online corroboration when no inbox relay answers). Covers both all-unreachable lists (including a dead sole inbox relay) and mixed lists whose remaining entries are `NotAllowed` or `Failing`. Supersedes `InboxRelayUnreachable`. | Persistently unreachable inbox entries | Shortest outage among `relays` / `43_200` (**seconds**) | `RemoveInboxRelay`, `AddInboxRelay` | **No working invitation relays.** None of your invitation relays are currently available (`{relay_count}` unreachable for over `{observed_duration}`). Replace or add working relays so you don't miss invitations. | Fix Relays |
| `InboxRelaysNotAllowed` | On `master` | `Warning` | At least one inbox entry is `NotAllowed` (`Retired`, `Invalid`, or `Unsafe`) beside ≥ 1 usable inbox entry. | Refused inbox entries | None | `RemoveInboxRelay` | **Unsupported invitation relay listed.** `{relay_count}` inbox relay(s) cannot be used (`{fault_summary}`). Remove them so senders don't deliver invitations to dead addresses. | Remove Relays |
| `InboxRelayFailing` | On `master` | `Warning` | At least one inbox entry is `Failing` (refused inbox read under `local_signing`: `AuthenticationRequired`, `PaymentRequired`, or `Restricted`) beside ≥ 1 usable inbox entry. | Failing inbox entries | None | `RemoveInboxRelay` | **An invitation relay refused access.** `{relay_count}` inbox relay(s) rejected your account when checked. Remove them to avoid missed invitations. | Remove Relays |
| `InboxRelayUnreachable` | On `master` | `Warning` | One or more allowed inbox relays have been persistently unreachable/timing out for **≥ 12h** (`>= 43_200s`) across **≥ 2** corroborated checks (offline-device rule), beside ≥ 1 usable inbox relay. | Persistently unreachable inbox entries | Longest outage among listed relays / `43_200` (**seconds**) | `RemoveInboxRelay` | **An invitation relay has been offline.** `{relay_count}` inbox relay(s) haven't responded for `{observed_duration}`. Consider removing them. | Review Relays |
| `InboxRelayRestrictsSenders` | On `master` | `Warning` | An allowed inbox relay's NIP-11 document advertises `auth_required`, `payment_required`, or `restricted_writes` (beside ≥ 1 usable inbox relay), which can block third-party inviters even when the owner's own read succeeds. | Restricted inbox entries | None | `RemoveInboxRelay` | **An invitation relay restricts senders.** `{relay_count}` inbox relay(s) require authentication, payment, or restricted access, which can block new people from inviting you. | Review Relays |
| `RelayEventLimitTooSmall` | On `master` | `Warning` (Inbox `< 128 KiB`, NIP-65-only `< 64 KiB`) or `Notice` (Inbox `< 512 KiB`) | Effective max event size (`min(deployment_override, max_message_length - 10, max_content_length, learned_max_event_bytes)`) on an allowed account relay is compared against framing-adjusted floors (`threshold - 10`) so advertised 64 KiB / 128 KiB / 512 KiB `max_message_length` values pass their own floor: on **Inbox** relays, **`< 128 KiB - 10`** (`131_062` bytes, `COMMIT_SIZE_FLOOR_BYTES`) → `Warning`, or **`131_062..524_278` bytes (`< 512 KiB - 10`)** → `Notice` (headroom for large / post-quantum events); on **NIP-65-only** relays (which carry KeyPackages and account metadata rather than commits or Welcomes), **`< 64 KiB - 10`** (`65_526` bytes, `LEARNED_EVENT_SIZE_FLOOR_BYTES`) → `Warning` only (no 512 KiB `Notice`). Emitted separately per severity tier (at most one `Warning` and one `Notice` so `(kind, severity)` stays unique). Never emitted when unknown. | Matching account relays | Smallest effective limit among `relays` / `131_072` (`Warning` when any Inbox relay is affected), `65_536` (`Warning` when only NIP-65-only relays are affected), or `524_288` (Inbox `Notice`) (**bytes**) | `RemoveInboxRelay` and/or `RemoveNip65Relay` (dual-role relays include `RemoveNip65Relay` only when below the 64 KiB NIP-65 floor too) | **`Warning`:** **Relay size limit is too small.** `{relay_count}` relay(s) limit events to `{observed_bytes}` (at least `{recommended_bytes}` is recommended). Mention invitation impact only when an affected relay has the `Inbox` role.<br>**`Notice`:** **Limited relay size headroom.** `{relay_count}` relay(s) cap events at `{observed_bytes}` (`{recommended_bytes}` or more is recommended for large updates). | Review Relays |
| `Nip65RelayUnreachable` | On `master` | `Warning` | One or more allowed NIP-65-only relays have been persistently unreachable/timing out for **≥ 12h** (`>= 43_200s`) across **≥ 2** corroborated checks (offline-device rule). Never escalates to `Critical` because NIP-65 falls back to defaults. | Persistently unreachable NIP-65 entries | Longest outage among listed relays / `43_200` (**seconds**) | `RemoveNip65Relay` | **A general relay has been offline.** `{relay_count}` relay(s) in your general relay list haven't responded for `{observed_duration}`. | Review Relays |
| `Nip65RelaysNotAllowed` | On `master` | `Warning` | Published NIP-65 list includes one or more `NotAllowed` entries (`Retired`, `Invalid`, or `Unsafe`). Never escalates to `Critical` because MDK falls back to default relays for KeyPackage publication and discovery. | Refused NIP-65 entries | None | `RemoveNip65Relay` | **Unsupported general relay listed.** `{relay_count}` relay(s) in your general relay list cannot be used and slow down discovery. | Remove Relays |
| `RelayRequiresHighPow` | On `master` | `Warning` (`> 22` bits) or `Notice` (`16..=22` bits) | Effective PoW requirement (`max(nip11.min_pow_difficulty, learned_min_pow_difficulty)`) on an allowed account relay exceeds **`22` bits** (`MAX_WELCOME_POW_DIFFICULTY`, beyond MDK's mining cap) → `Warning`; or is **`16..=22` bits** (within cap but adds noticeable CPU/delay) → `Notice`. Emitted separately per severity tier if relays fall into both buckets. | Matching account relays | Highest required difficulty among `relays` / `22` (`Warning`) or `15` (`Notice`) (**PoW bits**) | `RemoveInboxRelay` and/or `RemoveNip65Relay` (by role) | **`Warning`:** **Relay requires unsupported spam protection.** `{relay_count}` relay(s) require more computational work (`{observed_bits}` bits, max supported `{recommended_bits}`) than clients support. Mention blocked invitations only when an affected relay has the `Inbox` role.<br>**`Notice`:** **Relay requires high spam protection.** `{relay_count}` relay(s) require extra spam-protection work (`{observed_bits}` bits), which can slow down publishing on mobile devices. Mention delayed invitations only when an affected relay has the `Inbox` role. | Review Relays |
| `TooManyInboxRelays` | On `master` | `Warning` (`> 10`) or `Notice` (`> 4`) | Allowed inbox relay count is **`> 10`** → `Warning` (above `16`, MDK caps inbox checks at `MAX_CHECKED_RELAYS = 16` and Welcome delivery falls back from one-by-one relay passes at `MAX_RELAYS_ASKED_ONE_BY_ONE = 16` to a single whole-route request); **`5..=10`** → `Notice`. | Excess/all inbox entries | Current inbox relay count / `4` (**relay count**) | `TrimInboxRelays` | **`Warning`:** **Too many invitation relays.** You have `{observed_count}` inbox relays (recommended: `{recommended_count}` or fewer). Extra relays slow down sync and may be skipped by senders.<br>**`Notice`:** **Many invitation relays configured.** You have `{observed_count}` inbox relays; keeping `{recommended_count}` or fewer improves battery life and reliability. | Trim Relays |
| `TooManyRelays` | On `master` | `Warning` (`> 16`) or `Notice` (`> 8`) | Total unique configured account relays (union of Inbox + NIP-65) is **`> 16`** → `Warning` (above MDK's 16-relay fanout/onboarding cap); **`9..=16`** → `Notice` (directory lookups cap at `SEARCH_MAX_WRITE_RELAYS_PER_AUTHOR = 4` per author). | All account relay entries | Current total unique relay count / `8` (**relay count**) | `TrimRelays` | **`Warning`:** **Too many relays configured.** Your account lists `{observed_count}` relays (recommended: `{recommended_count}` or fewer). Trimming unused relays improves startup speed and battery life.<br>**`Notice`:** **Large relay list.** Your account lists `{observed_count}` relays; keeping `{recommended_count}` or fewer keeps connections fast and reliable. | Trim Relays |
| `SingleInboxRelay` | On `master` | `Notice` | Exactly 1 **usable** inbox relay remains in the published inbox list (`Allowed`, not `Failing`, and not persistently unreachable), leaving no redundancy if that relay goes down. | That single relay | `1` / `2` (**relay count**) | `AddInboxRelay` | **Only one invitation relay configured.** Adding a second inbox relay helps ensure you still receive invitations if one relay goes offline. | Add Relay |

### Warning Interactions and Deduplication

- When `InboxListEmpty`, `NoAllowedInboxRelay`, or `AllInboxRelaysUnreachable` fires, MDK omits redundant lower-severity
  inbox warnings (`InboxRelaysNotAllowed`, `InboxRelayFailing`, `InboxRelayUnreachable`, `SingleInboxRelay`) for the
  same broken inbox list so the user gets one clear critical call to action. In a mixed list (for example one
  `Failing` or `NotAllowed` inbox relay beside one persistently unreachable inbox relay), `AllInboxRelaysUnreachable`
  is the `Critical` warning (`relays` lists the persistently unreachable entries matching `observed_value`), while each
  row retains its exact `state`/`fault` in `rows` and `propose_relay_repair` removes every non-usable entry atomically.
- If a single relay appears in both Inbox and NIP-65 lists and is persistently unreachable (`>= 12h`), it is reported
  under `InboxRelayUnreachable` (higher impact) rather than duplicated under `Nip65RelayUnreachable`.
- For `NoAllowedInboxRelay` and `AllInboxRelaysUnreachable`, `actions` lists both `RemoveInboxRelay` and
  `AddInboxRelay`. Manual callers must apply both in a single `set_account_inbox_relays` edit (or use
  `propose_relay_repair` / `apply_relay_repair`), because saving an empty inbox list is rejected.

---

## 4. Per-Relay Detail and Capabilities Contract (`RelayCapabilitiesSummary`)

Each `RelayHealthRow` represents one canonical relay URL across the account's Inbox and NIP-65 lists (sorted by `url`).

### Row Fields

**All fields are on `master`:**

- `url: String` — Canonical relay URL (key of `account_relay_liveness`; unparseable entries appear as published,
  trimmed).
- `roles: Vec<RelayRole>` — Ordered subset of `[Inbox, Write, Read]`.
- `state: RelayHealthState` — `Unchecked`, `Healthy`, `Suspected`, `Failing`, or `NotAllowed`.
- `fault: Option<RelayHealthFault>` — Set only for `NotAllowed` (`Retired`, `Invalid`, `Unsafe`), `Failing`, or
  `Suspected` (`AuthenticationRequired`, `PaymentRequired`, `Restricted`, `Unreachable`, `TimedOut`, `Unexplained`).
- `liveness: RelayLivenessStatus` — Pass-through of `account_relay_liveness` (`Unknown`, `Connecting`, `Connected`,
  `Offline`).
- `checked_at_unix: Option<u64>` — Unix seconds of the check that decided `state`.
- `checking: bool` — `true` while an active check of this relay is running.
- `last_healthy_unix: Option<u64>` — Most recent Unix timestamp when a check proved this relay healthy (persisted in
  `app-cache.sqlite3`).
- `unhealthy_since_unix: Option<u64>` — Unix timestamp of the first corroborated failure in the current unbroken
  unhealthy streak (persisted in `app-cache.sqlite3`; `None` when healthy or never failed).
- `consecutive_failures: u32` — Number of corroborated failed checks in the current unbroken streak (persisted in
  `app-cache.sqlite3`; resets to `0` on any healthy check).
- `capabilities: RelayCapabilitiesSummary` — Summary projected locally without network I/O from `shared.sqlite3`
  (`relay_nip11_cache`), deployment overrides (`relayEventLimits`), and runtime-learned limits:

| Field | Type | Source & Meaning |
| --- | --- | --- |
| `nip11_status` | `RelayNip11Status` (`Unknown`, `Available`, `Unavailable`, `Malformed`) | Outcome of the latest NIP-11 fetch. Distinguishes "not fetched / expired / unreachable / malformed" from an `Available` document that omits optional limits. |
| `effective_max_event_bytes` | `Option<u64>` | Minimum of deployment override, `limitation.max_message_length - 10` (framing), `limitation.max_content_length`, and fresh runtime-learned `TooLarge` refusal. `None` when no source sets a limit. |
| `max_content_length` | `Option<u64>` | Raw NIP-11 `limitation.max_content_length`, when advertised. |
| `min_pow_difficulty` | `Option<u8>` | Maximum of NIP-11 `limitation.min_pow_difficulty` and fresh runtime-learned `pow:` refusal. `None` when 0 or absent. |
| `auth_required` | `bool` | `true` when NIP-11 `limitation.auth_required` is true (always `false` unless `nip11_status == Available`). |
| `payment_required` | `bool` | `true` when NIP-11 `limitation.payment_required` is true. |
| `restricted_writes` | `bool` | `true` when NIP-11 `limitation.restricted_writes` is true. |
| `supports_negentropy` | `bool` | `true` when NIP-11 `supported_nips` includes NIP-77 (`77`). |
| `name` | `Option<String>` | Sanitized NIP-11 `name`, bounded to ≤ 128 UTF-8 bytes. |
| `software` | `Option<String>` | Sanitized NIP-11 `software`, bounded to ≤ 256 UTF-8 bytes. |
| `version` | `Option<String>` | Sanitized NIP-11 `version`, bounded to ≤ 64 UTF-8 bytes. |

### Privacy and Hostile-Content Rules for Untrusted NIP-11 Strings

NIP-11 metadata comes from third-party relay operators and is untrusted input. Following
[Hostile Content](overview/hostile-content.md) (rules R4, R5, R7, R8) and
[Observability](overview/observability.md):

1. **MDK sanitization before exposure (on `master`):** Both `relay_nip11_cache` and `RelayCapsCache` strip
   non-whitespace ASCII/Unicode control characters, invisible formatting characters, and Unicode bidirectional
   overrides/isolates (matching [Hostile Content](overview/hostile-content.md#r8-display-safe-names) R8), collapse
   whitespace runs (including newlines/tabs) to single spaces, trim edges, and truncate on valid UTF-8 boundaries to
   `128` bytes (`name`), `256` bytes (`software`), and `64` bytes (`version`).
2. **Plain text only in every host:** Hosts **must** render `name`, `software`, and `version` as static, non-interactive
   plain text. Never parse Markdown or HTML, never auto-link URLs inside `software` (many relays set `software` to a git
   URL), and never interpret terminal escape sequences (CLI passes every untrusted string through `terminal_safe_text`).
3. **Canonical URL stays primary:** Always display the canonical relay `url` (or its host) as the primary row title and
   `name` only as secondary subtitle text, so a hostile relay cannot impersonate a well-known relay by setting `name`
   to another relay's hostname.
4. **No remote icon or link fetches:** MDK intentionally omits NIP-11 `icon`, `banner`, and `contact` URLs from
   `RelayCapabilitiesSummary`. Hosts must never fetch remote icons or operator web pages from NIP-11 documents (R7 IP
   privacy).
5. **Zero log/telemetry leakage:** Never include `url`, `name`, `software`, or serialized `RelayHealthRow` values in
   application logs, crash breadcrumbs, or analytics events.

---

## 5. Warning Dismissal / Snooze Semantics

Warning dismissal is owned by MDK and persisted per account in encrypted `app-cache.sqlite3` (on `master`), so
snoozing a warning works consistently across restarts and follows one rule set across all four apps.

### Keying and TTL

- **Dismissal key:** `(warning_kind, affected_relays_fingerprint)`.
  - `affected_relays_fingerprint` is a deterministic hex digest (SHA-256) computed by MDK over the sorted, deduplicated
    canonical URLs in `warning.relays` (with length-prefixed encoding so no two distinct sets collide; an empty
    `relays` list hashes to a fixed empty-set digest).
- **Default TTL:** **14 days** (`1_209_600` seconds), owned by MDK. `dismiss_relay_warning` applies this fixed 14-day
  snooze window across all four apps so dismissal behavior stays uniform (any configurable duration is deferred unless
  a concrete product requirement emerges).
- **Non-dismissible `Critical`:** MDK rejects dismissal of any `Critical` warning (`InboxListEmpty`,
  `NoAllowedInboxRelay`, `AllInboxRelaysUnreachable`) with a typed validation error. Hosts must omit the Dismiss/Snooze
  control on `Critical` banners and cards.

### Auto-Resurface Rules

A stored dismissal stops suppressing a warning immediately when **any** of the following happens:

1. **Severity escalation:** The warning's current `severity` is strictly greater than the `dismissed_severity` stored
   when the user snoozed it (for example `TooManyInboxRelays` moving from `Notice` at 6 relays to `Warning` at 11
   relays, `RelayEventLimitTooSmall` dropping from `< 512 KiB` `Notice` to `< 128 KiB` `Warning`, or
   `RelayRequiresHighPow` increasing from `Notice` to `Warning`).
2. **Affected relay set changes:** Adding, removing, or newly failing a relay changes `affected_relays_fingerprint`, so
   the warning no longer matches the prior dismissal key and surfaces immediately.
3. **TTL expiration:** `now_unix >= dismissed_until_unix`. Expired dismissal rows are ignored on read and pruned
   opportunistically on write.
4. **Explicit clear:** Calling `clear_dismissed_relay_warnings(account_ref)` deletes all dismissal rows for the account.

### API and Interaction with `active_highest_severity` (on `master`)

- `AccountRelayWarning` gains:
  - `affected_relays_fingerprint: String` — Deterministic hash of `warning.relays`, paired with `kind` to form the
    dismissal key `(warning_kind, affected_relays_fingerprint)` passed to `dismiss_relay_warning`.
  - `dismissed: bool` — `true` while an active, non-escalated snooze covers this warning.
  - `dismissed_until_unix: Option<u64>` — Expiration timestamp when `dismissed == true`.
- `AccountRelayHealth` gains:
  - `active_highest_severity: Option<RelayWarningSeverity>` — Maximum `severity` among warnings with
    `dismissed == false` (`None` when all warnings are cleared or snoozed).
- Runtime commands:
  - `dismiss_relay_warning(account_ref, kind, affected_relays_fingerprint) -> Result<AccountRelayHealth, AppError>`
  - `clear_dismissed_relay_warnings(account_ref) -> Result<AccountRelayHealth, AppError>`
- Both commands return the refreshed `AccountRelayHealth` and emit `RelayHealthChanged` when `announced()` changes, so
  banners on other screens (for example Chats behind Settings) update immediately.

---

## 6. Consent-Gated 1-Tap Repair Flow (`RelayRepairProposal`)

MDK generalizes the lossless, tag-preserving onboarding repair logic in
`crates/marmot-app/src/runtime/onboarding/relay_repair.rs` into a live account repair flow (`crates/marmot-app/src/relay_repair.rs`,
on `master`). MDK **never** edits or republishes kind `10050` or kind `10002` events on its own; every mutation requires
an explicit user confirmation of a concrete proposal.

### API Shape (on `master`)

- `propose_relay_repair(account_ref, scope: RelayRepairScope) -> Result<RelayRepairProposal, AppError>`
  - Pure local computation over cached kind `10050` / `10002` signed events, dial policy, persisted health checks,
    NIP-11 capabilities, and deployment defaults. Performs zero network I/O and never signs or publishes.
  - `RelayRepairScope`:
    - `All` — Proposes repairs for both Inbox (kind `10050`) and NIP-65 (kind `10002`) lists.
    - `InboxOnly` — Inbox list only (used by inbox warning banners and inbox settings cards).
    - `Nip65Only` — NIP-65 list only (used by NIP-65 warning banners and general-relay settings cards).
  - `RelayRepairProposal` carries:
    - `mode: RelayRepairMode` (`Applicable` vs. `NoChanges` vs. `ManualReview` when malformed/ambiguous tags or lack of
      healthy defaults prevent safe automatic repair).
    - `proposal_id` / staleness guards (`base_inbox_event_id`, `base_nip65_event_id`, `base_inbox_created_at`,
      `base_nip65_created_at`) so `apply_relay_repair` refuses stale proposals if a list changed concurrently.
    - Per-list exact tag diffs (`inbox_changes`, `nip65_changes`), each naming `disposition` (`Retained`, `Removed`,
      `Added`), canonical `url` (or raw fields for preserved unknown tags), `roles`, and typed `reason: RelayRepairReason`
      (`Retired`, `Invalid`, `Unsafe`, `Failing`, `PersistentlyUnreachable`, `EventLimitTooSmall`, `RestrictsSenders`,
      `RequiresHighPow`, `ExcessCount`, `RestoresMinimumRedundancy`).
    - Summary lists (`adding`, `removing`, `retaining`) for direct host sheet rendering without diff reconstruction.
- `apply_relay_repair(account_ref, proposal: RelayRepairProposal) -> Result<RelayRepairApplyOutcome, AppError>`
  - Revalidates the proposal locally before signing: confirms (1) the account's current cached relay lists still match
    the proposal's staleness guards (`base_inbox_event_id`, `base_nip65_event_id`, `base_inbox_created_at`,
    `base_nip65_created_at`), and (2) re-evaluating the proposal's `scope` against current dial policy, persisted
    health checks, and NIP-11 capabilities still produces an `Applicable` proposal with the same resulting relay edits
    under the same scope-specific rules used by `propose_relay_repair` (applying the role-specific eligibility
    predicate and the ≥ 2 repair-eligible inbox relay floor whenever the proposal modifies the inbox list, and never
    blocking a `Nip65Only` repair on inbox-list count). If lists, policy, health, or capabilities changed while the
    confirmation sheet was open, returns a typed `StaleRelayRepairProposal` error without signing or publishing
    anything so the host refreshes and re-confirms.
  - Signs and publishes the proposed kind `10050` and/or kind `10002` event(s) via the account's signer (prompting
    NIP-46/Amber only at this explicit user-confirmed step), updates the local directory cache, refreshes account
    routing, and emits `RelayHealthChanged`.
  - Follows [Multi-Step State Changes](overview/multi-step-state-changes.md): confirms only lists whose publication
    succeeded and reports per-list publish outcomes (`inbox_published`, `nip65_published`, updated `health`).

### Deterministic Removal Ranking

When proposing removals or trimming excess relays, MDK ranks candidates strictly in this deterministic order:

1. **Policy-refused (`NotAllowed`):** `Retired`, then `Invalid`, then `Unsafe`.
2. **Check-confirmed `Failing`:** Relays that refused the account's inbox check under `local_signing`
   (`PaymentRequired`, then `Restricted`, then `AuthenticationRequired`).
3. **Persistently unreachable (≥ 12h, ≥ 2 corroborated checks):** Longest unhealthy duration first (`unhealthy_since_unix`
   ascending).
4. **Event limit below floor (Inbox `< 128 KiB - 10`; NIP-65 `< 64 KiB - 10`):** Smallest `effective_max_event_bytes` first.
5. **Sender-restricted inbox relays:** NIP-11 `payment_required`, then `restricted_writes`, then `auth_required`.
6. **Unsupported PoW (`> 22` bits):** Highest `min_pow_difficulty` first.
7. **Excess count trimming (to target count: `4` inbox / `8` total):** On Inbox, relays with `< 512 KiB - 10` headroom first, then
   moderate PoW (`16..=22` bits), then `Suspected` / `Unchecked` before `Healthy`, with deterministic reverse
   lexicographical URL tie-breaking so repeated calls on identical state always produce the exact same proposal.

### Role-Specific Eligibility and Atomic ≥ 2-Healthy-Inbox-Relay Floor

Both retained relays and deployment-default replacement candidates are evaluated against one role-specific
**repair-eligible** predicate so a repair never reintroduces a relay that fails the same checks it just pruned:

- **All roles (Inbox and NIP-65):** policy-`Allowed`, not persistently unreachable (`>= 12h`, `>= 2` corroborated
  checks), no known `effective_max_event_bytes` below the role's framing-adjusted floor (`64 KiB - 10` for NIP-65,
  matching `LEARNED_EVENT_SIZE_FLOOR_BYTES`; `128 KiB - 10` for Inbox, matching `COMMIT_SIZE_FLOOR_BYTES`), and no known
  `min_pow_difficulty > 22` bits (`MAX_WELCOME_POW_DIFFICULTY`).
- **Inbox (`kind 10050`) additionally:** not check-confirmed `Failing`, and no NIP-11 sender restriction
  (`auth_required`, `payment_required`, or `restricted_writes`).

Using this predicate:

- MDK **never** proposes an empty inbox list (which `set_account_inbox_relays` rejects).
- Whenever removing ineligible inbox relays would leave fewer than **2** repair-eligible inbox relays,
  `propose_relay_repair` atomically appends enough repair-eligible deployment default relays (deduplicated against
  retained entries) to reach at least **2** repair-eligible inbox relays in the same kind `10050` event.
- If fewer than **2** repair-eligible inbox candidates remain even after considering deployment defaults (for example
  a neutral deployment with no eligible defaults and fewer than 2 eligible existing inbox relays), `propose_relay_repair`
  returns `RelayRepairMode::ManualReview` with no auto-apply button so the user adds relays manually instead of
  publishing an under-provisioned or incompatible list.

### Lossless Tag Preservation

- Retained relay tags keep their original field order, spelling, and NIP-65 markers (`read`, `write`, or unmarked).
- All unknown or non-relay tags (such as client tags or custom tags written by other Nostr clients) and original event
  `content` are preserved verbatim in the proposed event.
- Every removed tag appears explicitly in the proposal diff with its `RelayRepairReason`; nothing is silently dropped.

### Host Confirmation Sheet UX

Every host (iOS sheet, macOS modal/popover, Android bottom sheet/dialog, and `wn relays repair` interactive confirmation
prompt) presents the proposal before calling `apply_relay_repair`:

1. **Header:** Plain-language summary of what the repair fixes (for example "Fix your invitation relays").
2. **Diff sections:**
   - **Removing:** Each relay URL paired with a localized reason badge derived from `RelayRepairReason` (and duration or
     byte limit when applicable).
   - **Adding:** Each added relay URL labeled with its role ("Inbox" / "General") and reason ("Restores redundancy").
   - **Keeping:** Count of retained healthy relays (expandable to inspect the full list).
3. **Explicit actions:**
   - Primary button: **Apply Changes** (enabled only when `mode == Applicable`; never auto-triggered by opening the
     sheet or tapping a banner).
   - Secondary button: **Cancel** (closes without modifying lists).
   - Escape hatch: **Edit Manually** (routes to the manual relay editor; primary action when `mode == ManualReview`).
4. **Signing & conflict states:**
   - For external-signer accounts (NIP-46 / Amber), display a clear "Approve in your signer app…" progress state while
     `apply_relay_repair` awaits signature.
   - If `apply_relay_repair` returns `StaleRelayRepairProposal`, inform the user that relay status or lists changed,
     re-invoke `propose_relay_repair`, and display the updated diff for fresh confirmation.

---

## 7. ABI Evolution, CLI Parity, and Phased Adoption

### Additive UniFFI and C ABI Rules

Per [MarmotKit Compatibility](../../crates/marmot-uniffi/README.md#compatibility) and
[Marmot C Binary Compatibility](../../crates/marmot-c/README.md#binary-compatibility), generated Swift/Kotlin wrappers,
`include/marmot.h`, and the native library ship as one versioned unit. Within that discipline, `#4637` evolves the
surface additively to keep host upgrades mechanical:

1. **Append-only records and enums:** Append new fields at the end of `AccountRelayHealth`, `RelayHealthRow`, and
   `AccountRelayWarning`, and append new variants at the end of `RelayWarningKind`, `RelayHealthFault`,
   `RelayRepairAction`, `RelayRole`, and `RelayHealthState` (and their `Ffi` / `Marmot*` mirrors).
2. **C ABI optionality:** New scalar fields on `Marmot*` C structs use paired `bool has_<field>` flags (matching
   existing `has_fault`, `has_highest_severity`, and `has_checked_at_unix`). New optional strings are nullable `char *`
   owned by the parent struct and released by `marmot_account_relay_health_free` (or the corresponding
   `marmot_relay_repair_proposal_free` / `marmot_relay_repair_apply_outcome_free`).
3. **Mandatory default enum branches in Swift, Kotlin, and C:** Every `switch` (Swift / C) or `when` (Kotlin) over
   `RelayWarningKind`, `RelayHealthFault`, `RelayRepairAction`, `RelayRole`, `RelayHealthState`, `RelayNip11Status`, or
   `RelayRepairReason` **must** include a `default` / `else` branch:
   - Unknown `RelayWarningKind`: still honor `warning.severity` for banner/badge placement and render neutral fallback
     copy ("Relay configuration needs attention — review your Relay Settings"), never crashing or silently dropping a
     `Critical` warning.
   - Unknown `RelayHealthState` / `RelayHealthFault`: render as neutral status without claiming the relay is broken.
   - Unknown `RelayRepairAction`: route to Relay Settings instead of hiding the warning.

### `wn relays health` CLI Parity

`wn relays health [--check]` (`--json` and human-readable plain output) is already merged on `master` in
`crates/cli/src/commands/relays.rs` and serves as the first end-to-end consumer of every additive `#4637` surface:

- **Read vs. check:** `wn relays health` reads cached health without dialing; `wn relays health --check` starts the
  account worker if needed, runs `check_account_relays` (waiting cleanly if a fresh one-shot worker already started its
  initial check and returned `RelayCheckRunning`), and prints the resulting health.
- **JSON envelope stability:** `wn --json relays health` keeps all existing keys (`account_id`, `npub`, `inbox_list`,
  `falls_back_to_defaults`, `highest_severity`, `rows`, `warnings`) and adds new fields additively
  (`active_highest_severity`, per-row `last_healthy_unix` / `unhealthy_since_unix` / `consecutive_failures` /
  `capabilities`, per-warning `observed_value` / `recommended_value` / `affected_relays_fingerprint` / `dismissed` /
  `dismissed_until_unix`).
- **Plain-text safety:** Every untrusted string (`url`, `capabilities.name`, `capabilities.software`,
  `capabilities.version`) passes through `terminal_safe_text` before output; `Suspected` renders as `could not verify`.
- **Companion repair command (on `master`):**
  - `wn relays repair [--scope all|inbox|nip65] [--apply --proposal-id <id>]` exercises `propose_relay_repair`
    (printed as a readable diff and `--json` proposal) and `apply_relay_repair` (gated on explicit `--apply
    --proposal-id <id>`, never applying implicitly).
- **Optional CLI follow-up:** Dedicated CLI dismissal commands (wrapping `dismiss_relay_warning` /
  `clear_dismissed_relay_warnings`, already exposed in Rust, UniFFI, and C ABI) may be added separately if needed.

### Phased Adoption Across Hosts

All four surfaces are available on `master` in Rust, `marmot-uniffi` (`MarmotKit`), and `marmot-c`; hosts can still
adopt them incrementally:

1. **Core banner & checks:** Subscribe to `RelayHealthChanged`, read `account_relay_health`, display warnings using the
   Severity-to-UI table above, keep `default` branches on all relay health enums, and wire an explicit "Check Relays"
   button to `check_account_relays`.
2. **Capabilities & expanded warnings:** Render `RelayCapabilitiesSummary` and reachability history in Relay Settings,
   interpolate `observed_value` / `recommended_value` across all 14 `RelayWarningKind` variants, and apply the
   plain-text hostile-content rules to `name` / `software` / `version`.
3. **Dismissal/snooze:** Drive app-level banner/badge triggers from `active_highest_severity` and wire
   `dismiss_relay_warning` / `clear_dismissed_relay_warnings` (omitting Dismiss on `Critical`).
4. **Consent-gated repair:** Replace manual-only CTAs on banners and settings cards with the `RelayRepairProposal`
   confirmation sheet backed by `propose_relay_repair` and `apply_relay_repair`.

---

## Related

- [App Core Boundary](overview/app-core-boundary.md#host-app-boundary): MDK vs. host-app ownership rules.
- [App SQLite Storage Boundaries](further-context/app-sqlite-storage-boundaries.md): `shared.sqlite3` vs.
  `app-cache.sqlite3` authority and privacy boundaries.
- [Hostile Content](overview/hostile-content.md): display-safe untrusted strings (R8), link safety (R4/R5), and
  third-party fetch privacy (R7).
- [Dial Safety](overview/dial-safety.md): pinned HTTPS fetch discipline used by `RelayCapsCache`.
- [Observability](overview/observability.md): privacy-safe logging rules prohibiting relay URLs and untrusted strings in
  logs.
- [Multi-Step State Changes](overview/multi-step-state-changes.md): validation, compensation, and reality-reflecting
  confirmation rules applied to `apply_relay_repair`.
- [MarmotKit Account Relay Health](../../crates/marmot-uniffi/README.md#account-relay-health) and
  [Marmot C Account Relay Health](../../crates/marmot-c/README.md#account-relay-health): shipped binding reference.
