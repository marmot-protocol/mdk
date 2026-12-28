---
title: "MDK Living Product Constitution"
created: 2026-12-20
updated: 2026-12-28
tags: [marmot, mdk, strategy, product, governance]
status: living
---

# MDK Living Product Constitution

The canonical guide to what MDK optimizes for, what is prioritized right now, what we say no to, and how autonomous
agents and humans divide work across the Marmot ecosystem.

Plans, PR checklists, and design details still live in GitHub tracking issues. This document stays short (~1–2 pages)
and is refreshed weekly via a human-reviewed PR (never auto-merged) so strategy and taste do not drift.

---

## 1. Mission & Product Taste

- **Dual role:** MDK is both the Rust reference implementation of the
  [Marmot Protocol](https://github.com/marmot-protocol/marmot) and the shared multi-account product runtime
  (`marmot-app`, `marmot-uniffi`, `marmot-c`, `wn` CLI) for White Noise iOS, Android, macOS, and Linux.
- **Thick protocol + thin host apps:** Implementation-neutral wire rules live in `marmot-protocol/marmot` (see
  [protocol-boundary.md](./marmot-architecture/overview/protocol-boundary.md) and
  [required-features.md](./required-features.md)). Shared product policy, persistence, projections, recovery, and
  security verdicts live in MDK ([app-core-boundary.md](./marmot-architecture/overview/app-core-boundary.md)). Host apps
  stay minimal display and platform-adapter shells.
- **Security and reliability before feature breadth:** Post-quantum MLS (`0x0020`, `ReInit`, `marmot-push-v2`),
  deterministic convergence across unreliable relays, privacy-safe plumbing, and fail-closed safety invariants beat
  shipping half-baked features.
- **Technology decoupling:** Keep the CGKA backend, transport (Nostr today; alternative transports later), and blob
  storage swappable behind clean crate boundaries ([target-architecture.md](./marmot-architecture/overview/target-architecture.md)).
  Never leak transport specifics into `cgka-traits`, `cgka-engine`, or `storage-sqlite`.
- **Anti-bloat taste:** Prefer deleting dead code, shrinking public surface, and tightening internal boundaries over
  adding flags, compatibility shims, or speculative abstractions.

---

## 2. Priorities

*Baseline (`v0.25.0`, `master` on `0.26.0-dev`): multi-device account linking, post-quantum MLS (`0x0020`), automatic
`ReInit` upgrade with lineage continuity, `marmot-push-v2`, peer PQ key pinning, linked-device PQ seed sharing,
hostile-content verdicts, off-worker local read snapshots, sends that no longer wait for unrelated chats to recover
history or retry secondary relays (`#4013`), account-relay health diagnostics and guided repair (`#4637`), large-group
joinability within relay event-size limits (`#2336`), and host-set Tor/SOCKS5 network policy (`#4972`) are shipped.*

### Ongoing Pillars (Continuous)

- **Reliability, convergence & architectural hygiene:** Burn down flaky tests (`#3351`), harden multi-relay
  convergence, resolve audit findings and unowned state (`#4936`), and protect restart and offline recovery across
  every host.
- **Performance & build hygiene:** Trim dependencies by build target (`#4730`), keep reads and sends responsive, and
  keep Rust build/test loops lean. A send still holds the account worker while it waits for its relays. Moving that
  wait off the worker (`#4013`, Phase 2C) is deferred unless telemetry shows new stalls.

### Near-Term Strategic Bets (Ordered)

1. **Group-relay health & frictionless recovery (`#4704`):** Relays vary widely in behavior, auth, and event-size
   limits. With account-relay health diagnostics and guided repair landed (`#4637`), push out to group relays with
   `group_relay_health` diagnostics, NIP-11 advisories, and admin-gated group relay repair.
2. **Metadata & plumbing privacy hardening (`#4440`, `#4220`, `#5015`):** Land the near-term low- and medium-hanging
   metadata, plumbing, optional embedded Tor via Arti (`#5015`), and hostile-content containment improvements across
   MDK and hosts. *(Deeper transport-level metadata protection ultimately depends on a future transport shift; do not
   block near-term hardening on it.)*
3. **Multi-device parity & thin-host consolidation (`#4424`):** Move remaining client-local account and
   per-chat state into MDK so iOS, Android, macOS, Linux, and `wn` operate from the same baseline and API calls.
4. **Larger-community tooling (upcoming design; `#2336` shipped):** With large-group joinability within relay
   event-size limits landed (`#2336`), design and build the next primitives and management tools larger communities
   need — including invite links and large-group administration — working through the protocol and product details
   deliberately.
5. **Autonomous engineering loop (`#4665`):** Dial in the GitHub + T3 swarm control room, Morning Digest, sandboxed
   public triage, and high-throughput verified delivery across MDK and downstream apps.

*Deferred off the active near-term list:* Next-horizon P2P / mesh transport exploration (`#4444`, FIPS / BLE mesh) stays
parked as longer-horizon research until the near-term bets above are well in hand.

---

## 3. Explicit Non-Goals

- **No host-specific UI/UX rendering or navigation inside MDK.** MDK provides shared `marmot-app` presentation helpers,
  verdicts, and projections so hosts stay consistent, while layout, themes, navigation, and platform UX stay in the
  hosts.
- **No bespoke app-side workarounds or forked bindings.** When a shared capability is missing, implement and test it in
  MDK first, expose it through bindings, and adopt the published artifact in host apps.
- **No changes that weaken security or safety invariants:** MLS forward/post-compromise security, privacy-safe
  observability ([observability.md](./marmot-architecture/overview/observability.md)), dial safety
  ([dial-safety.md](./marmot-architecture/overview/dial-safety.md)), hostile-content containment
  ([hostile-content.md](./marmot-architecture/overview/hostile-content.md)), and local artifact safety
  ([local-artifact-safety.md](./marmot-architecture/overview/local-artifact-safety.md)) are non-negotiable.
- **No agent-connector or bot-harness code inside MDK.** Agent integrations live in `marmot-protocol/marmot-agents`.
- **No global consensus or blockchain-style network coordination.** Marmot groups remain independent.
- **No unapproved speculative public APIs or hidden shims.** Deliberate experiments are welcome — and removable if they
  do not pan out — as long as they are explicitly called out under an approved tracking issue rather than slipped in ad
  hoc.

---

## 4. Autonomy Tiers

| Tier | Scope | Approval Gate |
| --- | --- | --- |
| **Tier 0a — Autonomous** | Confirmed bugs with concrete repro + failing test; measurable performance regressions; dead code, duplication removal, redundant test pruning, clippy/doc debt, and single-crate internal cleanups with zero public API, wire, or behavior change. | Autonomous end-to-end via `land-change` + cross-model `review-local` + continuous Canary. |
| **Tier 0b — Propose** | Cross-crate architectural refactors, internal boundary redesigns, and large dependency or schema cleanups. | Proposed in the Morning Digest; human approves, defers, or rejects before execution. |
| **Tier 1 — Human-gated** | New public APIs or FFI exports, Marmot wire/protocol changes, new product features, breaking schema/contract changes, deliberate experiments, and edits to this Constitution (including internal team proposals). | Explicit human approval + tracking issue before swarm execution. |

---

## 5. Ecosystem Repo Map

Canonical repositories watched by the Morning Digest, cross-repo triage, and downstream RC verification:

| Role | Repository | Canonical Forge / Notes |
| --- | --- | --- |
| **Protocol spec** | `marmot-protocol/marmot` | GitHub — implementation-neutral protocol specification |
| **Core & bindings** | `marmot-protocol/mdk` | GitHub — Rust core, Swift/Kotlin/C bindings, `wn` CLI |
| **White Noise iOS** | `marmot-protocol/whitenoise-ios` | GitHub |
| **White Noise Android** | `marmot-protocol/whitenoise-android` | GitHub |
| **White Noise macOS** | `marmot-protocol/whitenoise-mac` | GitHub |
| **White Noise Linux** | [White Noise Linux (ngit / Committish)](https://committish.app/r/naddr1qvzqqqrhnypzqen829vwvvu0az0a5svwg2st72n69vfj2pxax3lszkscjudkg3psqyv8wumn8ghj7un9d3shjtnr093x2un8w4ujuenedyq3gamnwvaz7tmjv4kxz7fwdenkjapwv3jhvqqsv3shy6mdv968getj94kxjmn40qlzryl7) | Canonical forge on ngit (`naddr1qvzqqqrhnypzqen829vwvvu0az0a5svwg2st72n69vfj2pxax3lszkscjudkg3psqyv8wumn8ghj7un9d3shjtnr093x2un8w4ujuenedyq3gamnwvaz7tmjv4kxz7fwdenkjapwv3jhvqqsv3shy6mdv968getj94kxjmn40qlzryl7`); `marmot-protocol/whitenoise-linux` on GitHub is a mirror |
| **Push server** | `marmot-protocol/transponder` | GitHub — Marmot notifications server |
| **Agent connectors** | `marmot-protocol/marmot-agents` | GitHub — AI agent harness connectors |
| **Independent interop** | `marmot-protocol/marmot-ts` | GitHub — informational only (external TypeScript implementation; not auto-modified by MDK swarms) |

---

## 6. Maintenance

- **Weekly refresh:** A scheduled maintenance pass compares the past week's merged PRs and active tracking issues
  against this file and opens a human-reviewed PR **only** when there is a concrete delta (completed bets, newly
  approved priorities, or drifted boundaries).
- **Human-only merge:** Changes to `docs/product-constitution.md` are always **Tier 1** — agents may propose updates,
  never auto-merge them.
