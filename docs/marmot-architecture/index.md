---
title: "Marmot Architecture — Index"
created: 2026-04-15
updated: 2026-12-19
tags: [marmot, architecture, index]
---

# Marmot Architecture — Index

A technical reference for the Marmot stack: where the current architecture stands, which contracts are becoming spec
text, and which older notes are kept only for background.

This wiki is organized in two tiers:

1. **`overview/`** — **short, one-page docs**. Each covers one theme. Read these first; these are the docs to share with
   a new engineer.
2. **`further-context/`** — **deep reference material**. Longer design docs, historical decision tracking, codebase
   surveys, and older exploration notes. Check the status banner before treating a further-context doc as current.

---

## Start here — overview (one page each)

Written to be readable in 5 minutes each, shareable as a package.

- **Doc:** [**`overview/executive-summary.md`**](./overview/executive-summary.md)
  - **What it covers:** **The one-pager.** Problem, what we're optimizing for, what we're NOT optimizing for, target
    state. Share this with a new engineer.

- **Doc:** [`overview/protocol-boundary.md`](./overview/protocol-boundary.md)
  - **What it covers:** Where the line is between protocol and application. The test for putting new features on the
    correct side.

- **Doc:** [`overview/target-architecture.md`](./overview/target-architecture.md)
  - **What it covers:** The four components (CgkaEngine, TransportPeeler, TransportAdapter, application) and their trait
    boundaries.

- **Doc:** [`overview/capability-negotiation.md`](./overview/capability-negotiation.md)
  - **What it covers:** Why the capability system is load-bearing and what every client must implement.

- **Doc:** [`overview/custom-extensions.md`](./overview/custom-extensions.md)
  - **What it covers:** The inherit-vs-define decision framework. The MLS Safe Extensions framework (draft-09).

- **Doc:** [`overview/nostr-role.md`](./overview/nostr-role.md)
  - **What it covers:** Nostr's three distinct roles — identity, app message format, transport — and which are
    pluggable.

- **Doc:** [`overview/nostr-account-transport.md`](./overview/nostr-account-transport.md)
  - **What it covers:** Working note on Nostr user directory, account bootstrap, relay plane, group routing, and relay
    safety policy.

- **Doc:** [`overview/nostr-bounded-acquisition-interface.md`](./overview/nostr-bounded-acquisition-interface.md)
  - **What it covers:** Bounded finite-REQ reads (`FiniteRequests::fetch`) and notification-loss evidence (`notification_loss.rs`) at the Nostr transport boundary.

- **Doc:** [`overview/nostr-consumer-inventory.md`](./overview/nostr-consumer-inventory.md)
  - **What it covers:** Complete Nostr consumer map (live 445, inbox 1059, live/ordinary/strict directory, inspections,
    previews/stickers, KeyPackage recovery, history recovery, pairing, NIP-46, publishing), shared vs domain-specific
    guarantees, retired implementations, and release-build resource verification (`#2897`).

- **Doc:** [`overview/transport-agnosticism.md`](./overview/transport-agnosticism.md)
  - **What it covers:** Working note on where transport pluggability stops today: leak inventory from the FIPS spike and
    PRs #1513/#1521/#1514, the five seams (directory, peeler injection, endpoint type, blob store, composition-root
    bundle), and the sequencing to real carrier swaps.

- **Doc:** [`overview/app-core-boundary.md`](./overview/app-core-boundary.md)
  - **What it covers:** The MDK/host-app ownership contract, including Android as a minimal display/platform layer,
    shared runtime rules, bindings and storage boundaries.

- **Doc:** [`overview/marmot-app-runtime.md`](./overview/marmot-app-runtime.md)
  - **What it covers:** The implemented first slice of the multi-account `marmot-app` runtime, its shared Nostr relay
    plane, and the daemon and CLI boundary.

- **Doc:** [`overview/thread-messages.md`](./overview/thread-messages.md)
  - **What it covers:** The client contract for inline replies (kind 9) and NIP-22 thread messages (kind 1111): wire
    format, older forms MDK still reads, typed row fields, chat activity and display rules with and without a thread
    view.

- **Doc:** [`overview/cgka-engine-quality-and-vectors.md`](./overview/cgka-engine-quality-and-vectors.md)
  - **What it covers:** Near-term engine quality target: whitenoise-rs integration, chaos coverage, scenario vectors,
    and byte-level vectors.

- **Doc:** [`convergence-reliability-plan.md`](./convergence-reliability-plan.md)
  - **What it covers:** Tracked assurance, constant review, simulator architecture, verification gates, workload
    campaigns, and the path from an engine black box to app/process/container simulation.

- **Doc:** [`distributed-convergence-campaigns.md`](./distributed-convergence-campaigns.md)
  - **What it covers:** Container-first distributed campaign operation, the narrow VM escalation boundary, reproducible
    manifests, private evidence, and the scope of distributed test claims.

- **Doc:** [`overview/observability.md`](./overview/observability.md)
  - **What it covers:** Privacy-safe tracing/logging rules and the repo-wide tracing audit guardrail.

- **Doc:** [`overview/local-artifact-safety.md`](./overview/local-artifact-safety.md)
  - **What it covers:** Restrictive-by-construction creation of local files, sockets, and databases: the
    `fs-private` helpers, the one octal-mode parser, the DB sidecar/PRAGMA-at-open rules, and the close-before-host-
    suspension rules that release WAL and root-lease file locks.

- **Doc:** [`overview/hostile-content.md`](./overview/hostile-content.md)
  - **What it covers:** The contract every client follows for links and attachments from a compromised group member:
    rules R1–R9 and their owners, MDK's link and attachment verdicts, the shared link and attachment confirmations,
    media containment per platform, and the fetch policy.

- **Doc:** [`overview/multi-step-state-changes.md`](./overview/multi-step-state-changes.md)
  - **What it covers:** The no-torn-writes convention for multi-step operations: validate-before-mutate, full
    compensation on error paths, intent-before-side-effects, and confirmation that reflects reality (mdk#711).

- **Doc:** [`overview/current-state.md`](./overview/current-state.md)
  - **What it covers:** Implementations, merged MIPs, the current CGKA engine workspace, and known gaps.

- **Doc:** [`overview/direction.md`](./overview/direction.md)
  - **What it covers:** Where we're going after the CGKA engine/convergence work.

**Read order for a new engineer:** executive-summary → protocol-boundary → target-architecture → capability-negotiation
→ nostr-role → app-core-boundary → marmot-app-runtime → cgka-engine-quality-and-vectors →
observability → custom-extensions → current-state → direction.

---

## Deeper reference — further-context

These are longer working documents. Go here when you need depth, not orientation.

### Protocol & architecture reference

- **Doc:** [`cgka-engine-spec.md`](./cgka-engine-spec.md)
  - **What it covers:** Draft normative CGKA engine spec: boundary, state, convergence, storage, conformance
    requirements.

- **Doc:** [`cgka-engine-canonicalization-contract.md`](./cgka-engine-canonicalization-contract.md)
  - **What it covers:** Draft CGKA engine canonicalization contract: post-peeling inputs, candidate-state graph, sync
    state, outputs, storage, conformance scenarios.

- **Doc:** [`convergence-reliability-plan.md`](./convergence-reliability-plan.md)
  - **What it covers:** Working program tracker for convergence assurance claims, constants, simulator milestones,
    verification ownership, and campaign exit gates.

- **Doc:** [`distributed-convergence.md`](./distributed-convergence.md)
  - **What it covers:** Draft convergence model for selecting one MLS branch from unordered multi-relay input.

- **Doc:** [`relay-delivery-telemetry.md`](./relay-delivery-telemetry.md)
  - **What it covers:** Measuring relay delivery behavior to tune convergence quiescence; cross-relay arrival spread,
    quiescence regimes, and the backfill/reconciliation backstop.

- **Doc:** [`relay-observability.md`](./relay-observability.md)
  - **What it covers:** Export contract for client-side relay performance telemetry: the opt-in/aggregate/k-anonymous
    privacy contract, metric catalogue, collection architecture, and the proposed observability.md amendment.

- **Doc:** [`telemetry.md`](./telemetry.md)
  - **What it covers:** Current implementation inventory for relay telemetry, OTLP export, engine reorg metrics,
    tracing/logging guardrails, local surfaces, and exactly what fields are collected or exported.

- **Doc:** [`usage-diagnostics.md`](./usage-diagnostics.md)
  - **What it covers:** Combined consent, stock Aptabase privacy disclosure, finite backend and host observations,
    bounded delivery, host adoption, operator queries, and separate deployment acceptance.

- **Doc:** [`audit-logging.md`](./audit-logging.md)
  - **What it covers:** Current implementation inventory for opt-in forensic JSONL logs, file identity, every event
    kind and metadata field, upload/tracker behavior, and downstream tooling guidance.

- **Doc:** [`account-relay-health.md`](./account-relay-health.md)
  - **What it covers:** Cross-app host integration and UX contract for account relay health (iOS, macOS, Android, `wn`
    CLI): MDK/host ownership, storage boundaries, severity-to-UI rules, full `RelayWarningKind` catalog and metric
    interpolation, `RelayCapabilitiesSummary`, dismissal/snooze semantics, consent-gated 1-tap repair, and ABI/CLI
    evolution.

- **Doc:** [`moderation-reports.md`](./moderation-reports.md)
  - **What it covers:** Private NIP-56 reports to the deployment's moderation team, gift-wrapped per NIP-59: event
    layers, labels, reader steps, and client durability, idempotency and privacy behavior. Additive to in-group
    moderation.

- **Doc:** [`runtime-state-bounds.md`](./runtime-state-bounds.md)
  - **What it covers:** Inventory of long-lived daemon and app runtime structures (maps, counters, handle sets, temp
    artifacts) with their bounds and eviction/reclamation rules, plus the tracked-resource discipline for adding new
    ones.

- **Doc:** [`storage-format-v2.md`](./storage-format-v2.md)
  - **What it covers:** MDK-local storage versioning, normalized protocol-message rows, the explicit stored-message
    binary envelope, legacy compatibility, snapshot-v2 decision gate, and upgrade/downgrade operations.

- **Doc:** [`further-context/app-sqlite-storage-boundaries.md`](./further-context/app-sqlite-storage-boundaries.md)
  - **What it covers:** Current ownership, durability, reconciliation, legacy-import, and migration contracts for the
    session, account-directory, and shared SQLite stores.

- **Doc:** [`further-context/dial-safety-collector-inventory.md`](./further-context/dial-safety-collector-inventory.md)
  - **What it covers:** Per-attempt collector and forensic-audit HTTP inventory behind the dial-safety overview:
    structural URL gates, resolve/validate/pin, disabled redirects and proxies, timeout budgets, and privacy-safe
    errors.

- **Doc:** [marmot-protocol/marmot](https://github.com/marmot-protocol/marmot)
  - **What it covers:** Marmot v2 protocol draft by stable protocol surface and app component.

### Current state — facts and analysis

- **Doc:** [`further-context/avatar-cache-storage.md`](./further-context/avatar-cache-storage.md)
  - **What it covers:** C7-A protected avatar storage, bounds, local-read costs and later acquisition/native boundaries.

- **Doc:** [`further-context/conversation-drafts.md`](./further-context/conversation-drafts.md)
  - **What it covers:** C5 M2 revision-safe composer metadata, conditional mutation, durable send handoff and wakeups.

- **Doc:** [`further-context/conversation-opening.md`](./further-context/conversation-opening.md)
  - **What it covers:** C5 M1 bounded storage opening, canonical anchors, read-state readiness and later screen inputs.

- **Doc:** [`further-context/chat-projections-native.md`](./further-context/chat-projections-native.md)
  - **What it covers:** C4 native list-window and account-attention contracts, ownership, validation and client handoff.

- **Doc:** [`further-context/chat-projection-inventory.md`](./further-context/chat-projection-inventory.md)
  - **What it covers:** Source-pinned inventory of chat-list, timeline, group, identity, and subscription projections;
    durable versus read-time state, update/recovery paths, and inputs to complete chat-screen contracts.

### Principles (lives at `docs/` top level)

- **Doc:** [`../required-features.md`](../required-features.md)
  - **What it covers:** Full principles statement for what Marmot the protocol defines and what it doesn't. The
    long-form version of `overview/protocol-boundary.md`.

