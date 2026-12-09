# AGENTS.md - docs

Docs guidance for agents.

## Current docs

Use `marmot-architecture/index.md` as the entry point. The `overview/` pages are the current orientation set. The
`further-context/` pages are deeper background and may contain older exploratory wording.

The Marmot protocol specification lives in `github.com/marmot-protocol/marmot`. Use it for implementation-neutral
Marmot protocol text. Keep repository and engine-specific notes in `marmot-architecture/` or crate docs.

`required-features.md` is the protocol boundary principles document. Treat it as a high-level constraint, not an
implementation checklist.

## Layout

- `marmot-architecture/` - architecture, contracts, and diagnostics; see `marmot-architecture/AGENTS.md`.
- `integration/` - versioned client integration guides (`<version>.md`), `README.md` index, and `TEMPLATE.md`.
- `release/` - concise per-version release notes plus `wn-homebrew.md` (Homebrew tap checklist).
- `external-signer-accounts.md` - accounts whose Nostr key is held by a host external signer.
- `explorations-of-multi-device.md` - exploratory, non-normative multi-device notes.
- `learnings.md` - historical log kept for archaeology only; do not treat as current contract.

## Editing rules

- Put plans in GitHub issues, not in `docs/`: PR sequences, extraction briefs, roadmaps and step lists. A change that
  spans several PRs gets a tracking issue holding its plan and a checklist of its PRs. Docs describe how the system
  works and why it is shaped that way; when a planned change lands, update the docs that describe the result. The
  older `*-plan.md` pages predate this rule; do not start new ones.
- Update `updated:` dates in front matter when changing a dated architecture page.
- Cite a doc page or one of its headings, never a line number (`page.md:120`), from docs and code comments alike:
  pages are rewritten, and a line citation goes stale without anything noticing.
- Keep spec-like language in `marmot-architecture/cgka-engine-spec.md`,
  `marmot-architecture/cgka-engine-canonicalization-contract.md`, and `marmot-architecture/distributed-convergence.md`.
- Keep overview docs short. Move long rationale into `further-context/`.
- When changing code behavior, update `marmot-architecture/overview/current-state.md` if the public status changed.
- Keep observability guidance current in `marmot-architecture/overview/observability.md` when tracing/logging policy
  changes.
- When a protocol rule graduates from exploratory architecture text, link to the matching document in
  `github.com/marmot-protocol/marmot` instead of copying the rule into multiple docs.

## Client integration and release documentation

`../crates/marmot-uniffi/README.md` is the current client integration entry point;
the binding crates' `API-GUIDE.md` files explain each export. CI generates both
references with signatures and source links. Versioned
`integration/<version>.md` guides explain the exact upgrade delta, while
`release/<version>.md` remains concise. Starting with 0.10.2, each release requires
both, with reciprocal links and an entry in `integration/README.md`.

Follow `../release.md#release-documentation`. Verify behavior against the named tags,
separate required adoption from optional features and automatic fixes, include platform
ownership/lifecycle examples and concrete validation, and state any remaining limitations.
Do not move release tags for documentation added after publication; mark those guides as
supplements and use a merged documentation commit URL when publishing release links.
Do not label lower-level APIs deprecated without actual source deprecation evidence.

## Verification

After doc changes, run `just agent-rules-gate` (relative links and anchors, the `index.md` catalogue, plan pages,
placeholders, line citations) and:

```sh
rg -n \
  "TODO|TBD|open question|future SQLite|production storage|retry-deferred|AlreadyAtEpoch.*Peel" \
  docs \
  --glob '!AGENTS.md'
```

Review matches before deciding whether they are stale.
