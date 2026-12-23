# AGENTS.md - crates/cgka-conformance-simulator/tests

Map for simulator tests.

Read `../RUNNING_CAMPAIGNS.md` for the supported operator entrypoints and `../SCALING_CAMPAIGNS.md` for the required
determinism, reachability, interaction-coverage, and promotion checks when adding generated coverage.

## Integration binaries (6)

- `app_runtime_journeys/main.rs` — public-runtime journeys (root), `app_runtime_interaction_journeys`, `app_runtime_adapter`, `public_app_families`, `app_generated_variance`, `app_reinit_auto_upgrade` (`test-policy-overrides`), `pq_multi_device_journeys` (PQ multi-device journeys; ReInit journeys gated on `test-policy-overrides`)
- `convergence_verification/main.rs` — `adversarial_reliability_campaigns`, `independent_reference_model`, `lifecycle_model`, `mutation_adequacy`, `policy_sweeps` (`test-policy-overrides`), `protocol_decision_gate`, `route_assurance`, `semantic_reduction`
- `process_orchestrator.rs` — standalone process-group orchestrator (exclusive nextest group)
- `proptest_invariants.rs` — standalone property suite (`conformance-slow`)
- `simulator/main.rs` — remaining simulator harnesses (23 modules sharing `support/offline_catchup.rs`)
- `tracing_audit.rs` — standalone std-only static tracing audit (`just tracing-audit`)

## Files

- **File:** `simulator/app_large_group.rs`
  - **Owns:** Public 10/20/50-member bulk/staged family contracts, whole-history assertion validation,
    exclusion-delivery-before-reinvitation regression, and explicit production-policy scale canaries.

- **File:** `support/offline_catchup.rs`
  - **Owns:** Compact reconstruction of the exact checkpoint 368/1,024-message inputs. Pinned SHA-256 values
    cover serialized metadata, actions and expected outcomes; compare against checkpoint `9282a643` before
    intentionally changing these workloads. Shared by engine regressions and public app journeys.

- **File:** `app_runtime_journeys/public_app_families.rs`
  - **Owns:** Seeded public send/leave, membership re-entry, admin handoff and small offline recovery family contracts,
    capability preflight, interaction coverage, and explicit real-socket strict oracle canaries.

- **File:** `app_runtime_journeys/main.rs`
  - **Owns:** Basic public app acceptance journeys and the explicit slow 1,024-message public catch-up gates,
    including the extra-epoch released-object replay regression (#1721),
    also selected by the nightly `public-app-catchup` job in `.github/workflows/simulator-nightly.yml` with production policy (not Required CI).
    Real local relay, SQLCipher roots, exact public payload/state checks, post-change messaging, and restart
    persistence. See `../APP_PATH_COVERAGE.md` for replay and evidence commands.
    `support/recovery_scorecard.rs` holds the large-account recovery scorecard: it asserts recovery correctness
    and an end state with nothing catching up and no notice, and records latency, per-relay traffic split by cause
    (first fetch, reconnect, retry and fallback for group events, other kinds apart) and idle downloads in
    `scorecard.json`.
    It measures the recovery runner, and records bob's per-endpoint history requests too.
    `support/recovery_runner_proofs.rs` holds the explicit slow recovery-runner proofs (mdk#2660): a stalled relay
    that never answers history, and 5,000 owed events through a restart, an idle window and a
    reconnect, with fairness asserted while the backlog is admitted. They also cover a six-epoch backlog opened
    while a relay stalls, with the wait for the first open and the spacing between opened messages bounded, and
    counted/empty per-REQ fences across two restarts. Upgrade conversion before the first quantum
    is owned by marmot-app's host tests.
    The named 6,000-event ordered-backlog regression retains the captured three-sender failure, competing live
    input, exact visible history and full account reopen. Failed proofs preserve their stopped fixture privately.
    Bob runs in process, and the adapter has no native backward pager; zero unlimited history windows witnesses that
    on the wire. The fence starts from actual packed-REQ EOSE counts, never a sleep-to-settle assumption. Count bob's own history requests
    (`client_history_requests`), and give any bound that an idle runner would meet a control that it fails.

- **File:** `app_runtime_journeys/app_runtime_interaction_journeys.rs`
  - **Owns:** Public app interaction journeys that the serialized generated families do not reach: two groups on
    one device with a removal and reopen, two admins editing different profile fields at the same instant, a
    concurrent invite plus rename, a member removed while its device is closed, a voluntary leave with three
    remaining auto-committers, and the explicit slow manual self-update. Same harness and evidence layout as `app_runtime_journeys.rs`; see `../APP_PATH_COVERAGE.md`.

- **File:** `app_runtime_journeys/app_reinit_auto_upgrade.rs`
  - **Owns:** The public automatic `ReInit` upgrade journey (mdk#3976): a direct message with only the direct-message
    tier on, then a three-member group whose two co-admins reopen with MDK's default tiers and run their passes at
    once, each settle on one post-quantum successor
    (the two-commit race itself is marmot-session's), with chat lists,
    unread counts and timelines free of kinds 462/463 and messaging afterwards. Ignored without
    `test-policy-overrides` (`just simulator-pq-auto-upgrade`).

- **File:** `app_runtime_journeys/large_group_self_updates.rs`
  - **Owns:** Post-join self-updates that several members of a 20-member group publish against one epoch: forks happen,
    every rotation still lands exactly once, and chat and commits work afterwards. Ignored without
    `test-policy-overrides` (`just simulator-fast-maintenance`).

- **File:** `app_runtime_journeys/pq_multi_device_journeys.rs`
  - **Owns:** Five post-quantum multi-device public-app acceptance journeys on loopback relay + loopback Blossom:
    PQ device pairing (`0x0020` device group + `0x800e`/`0x8011`/`0x800d` + `kind 478` seed sync across offline/restart +
    unlinked sign-in `other_pq_key` alert), multi-device staggered `ReInit` (`0x0001 -> 0x0020`, `test-policy-overrides`),
    `0x800d` same-account device removal races across separate OS processes, multi-device peer PQ key pinning
    (`PeerPqKeyUnconfirmed`, reorg-back Commit alert clearing, and confirmation), and push-v2 KEM hold & ReInit
    unblock (`post_quantum_push_hold`, `test-policy-overrides`).

- **File:** `convergence_verification/adversarial_reliability_campaigns.rs`
  - **Owns:** `adversarial-reliability/v1` catalog coverage, small headline regressions, and the ignored sustained,
    offline-flood, and self-update campaigns run by `just adversarial-reliability-ci`.

- **File:** `app_runtime_journeys/app_generated_variance.rs`
  - **Owns:** Public app family seed diversity, measured after removing labels, actors, and payload text.

- **File:** `simulator/app_recovery_expansion.rs`
  - **Owns:** Cheap contracts for the opt-in process-backed recovery workloads (`../APP_RECOVERY_EXPANSION.md`):
    replay/prefix/diversity/reachability, unexercised-race rejection, and relay-configuration preflight.

- **File:** `app_runtime_journeys/app_runtime_adapter.rs`
  - **Owns:** Long-lived black-box app-runtime adapter coverage, including owner-death child cleanup.

- **File:** `simulator/asymmetric_relay_release.rs`
  - **Owns:** Late input after a group is released on one relay's coverage: the past-epoch, sender-generation,
    gap-commit, rival-commit and rewind-horizon windows, pinned from both sides, plus ignored sweeps that assert
    where each window flips (#2660 phase 5).

- **File:** `simulator/candidate_state_graph.rs`
  - **Owns:** Selector/candidate graph policy tests.

- **File:** `simulator/canonical_scenarios.rs`
  - **Owns:** Scripted scenarios, vector fixtures, generated family checks, reports.

- **File:** `simulator/canonicalization_contract.rs`
  - **Owns:** Executable canonicalization contract behavior, including sync-state edge cases, exact materialized
    Commit/Proposal drops for permanently ineligible pure-policy branches, and a resolved parent's source-epoch
    mismatch while valid siblings remain selectable. These are public pure-algorithm arguments, not native MLS
    producers or NORMAL anchor/horizon configurations (mdk#3190).

- **File:** `simulator/failure_capsules.rs`
  - **Owns:** Capsule round trip (schedule, policy, resources) and exact commit replay from a sensitive checkpoint.

- **File:** `simulator/generated_policy_cases.rs`
  - **Owns:** Rust consumer for bounded policy cases shared with Tamarin generation.

- **File:** `simulator/issue_494_admin_promote_delivery.rs`
  - **Owns:** mdk#494 regression: a promoted peer receives the promoter's later messages without sending first.

- **File:** `convergence_verification/independent_reference_model.rs`
  - **Owns:** Production-independent symbolic selector/canonicalizer differential tests, including small shrinkable
    selector inputs, authentication/authorization, dependency closure, proposal expiry, and witness-free comparison.

- **File:** `convergence_verification/lifecycle_model.rs`
  - **Owns:** bounded Rust lifecycle mirror, fair bounded progress, crash/resource recovery, stranded-joiner repair, and
    stable-action-id counterexample-to-Scenario-IR validation.

- **File:** `simulator/large_group_family.rs`
  - **Owns:** Deterministic large-group size/admin/traffic profiles, replay metadata, strict whole-group terminal
    oracles, exact retained-join pending-work classification, sampled delivery/decryptability coverage, and the normal
    mid-size application and incremental-join executable canaries.

- **File:** `simulator/membership_reentry_family.rs`
  - **Owns:** Deterministic single/repeated departure and fresh-Welcome re-entry, restart/self-update/self-leave
    interactions, stale-Welcome recovery, strict terminal state/input/decryptability oracles, and family registration
    and prefix stability.

- **File:** `simulator/offline_catchup_family.rs`
  - **Owns:** Deterministic offline-backlog volume/recovery profiles, retained-relay enforcement, terminal-only
    reconnect, exact backlog multiplicity, strict pending-work/equivalence/decryptability oracles, and file-backed
    executable canaries.

- **File:** `simulator/offline_catchup_regression.rs`
  - **Owns:** The reduced `offline-catchup-pressure/v1` seed 17001 case 19 regression (16 commit rounds, first 368
    messages) with full payload multiplicity, exact state, and decryptability.

- **File:** `simulator/node_protocol.rs`
  - **Owns:** Versioned convergence-node JSONL protocol: observable quiescence, identifier-free errors, oversized-frame
    handling.

- **File:** `convergence_verification/mutation_adequacy.rs`
  - **Owns:** Exact executable mutation catalog coverage, kill assertions, and drift-checking
    `../MUTATION_MATRIX.md`.

- **File:** `convergence_verification/protocol_decision_gate.rs`
  - **Owns:** `../PROTOCOL_DECISIONS.md` and convergence-constant inventory pins, adopted protocol commit/value pin, exhaustive constant versioning classification, future required
    component rule, and closed-input scheduler/resource non-interference.

- **File:** `simulator/policy_case_tamarin_drift.rs`
  - **Owns:** Generated Tamarin seed rules and lemmas from `formal/tamarin/policy_cases.json` match the committed model.

- **File:** `convergence_verification/policy_sweeps.rs`
  - **Owns:** `test-policy-overrides` one-variable policy curves and named boundary failures.

- **File:** `simulator/openmls_replay_probe.rs`
  - **Owns:** OpenMLS replay and candidate materialization probes (classical `0x0001` and native PQ `0x0020`).

- **File:** `simulator/pq_pressure_and_chaos.rs`
  - **Owns:** Native PQ (`0x0020` + `0x8011` + `0x8014`) v3 preflight, file-backed `0x8011` restart persistence,
    `pq-large-group-pressure/v1` and `pq-offline-catchup-pressure/v1` family contracts and strict-oracle canaries,
    native `0x0020` `RecoverMembers` recovery, `RetainedRelaySubject` PQ ReInit chaos, and multi-device `0x800d`
    sibling mutual-removal + ReInit offline catch-up.

- **File:** `proptest_invariants.rs`
  - **Owns:** Property tests for selector order, canonicalization, capability matrices, lifecycle/restart behavior,
    generated send/leave histories, and delivery-profile convergence. Checks the property coverage matrix against
    the compiled property tests.
    `support/proptest_support.rs` holds this suite's private intent, delivery, and publish outcome strategies.

- **File:** `process_orchestrator.rs`
  - **Owns:** Multi-process orchestrator: isolated process roots, engine/app-runtime/process public-state equivalence,
    four-party cross-route checkpoints and ignored soaks/restart permutations, kill/reconnect/restart agreement,
    saved-input execution, capability and relay-map preflight, and private reports/capsules. Selected tests run in
    `just simulator-smoke`; the whole binary runs in the nightly lane.

- **File:** `simulator/process_campaign_runner.rs`
  - **Owns:** Real child-process campaign execution, exact saved-input/report provenance, fixture/capsule artifacts, and
    refusal to overwrite prior campaign evidence.

- **File:** `simulator/report_runner.rs`
  - **Owns:** Report artifact runner, oracle evidence, scenario coverage, and `--storage` over
    `MDK_CONFORMANCE_SQLITE_STORAGE` precedence, checked in child processes of the test binary.

- **File:** `convergence_verification/route_assurance.rs`
  - **Owns:** Route inventory liveness against source markers, `../CONVERGENCE_ROUTE_MATRIX.md` drift, and
    counterexample claims that a green run cannot silently close.

- **File:** `simulator/scenario_ir.rs`
  - **Owns:** Schema/compiler contract: every executable step kind declared, v3-only actions rejected in v2, authoring
    schema references, group-scoping and preflight failures.

- **File:** `convergence_verification/semantic_reduction.rs`
  - **Owns:** Dependency-aware reduction units that keep each fault paired with its recovery step.

- **File:** `simulator/sqlite_storage_modes.rs`
  - **Owns:** Harness storage-mode coverage over encrypted file-backed SQLite, including full close/reopen hydration,
    production WAL defaults, encrypted headers, and busy-writer retry behavior.

- **File:** `simulator/stateful_generator.rs`
  - **Owns:** `chat-journey/v1` determinism, legality, canonical IR, and report execution of both journey profiles.

- **File:** `tracing_audit.rs`
  - **Owns:** Repo-wide production tracing privacy audit.
  - **Keep it std-only.** The pull-request pre-check builds this one file with rustc alone
    (`scripts/check_tracing_audit.sh`, `just tracing-audit`), so it cannot use this crate or any dependency.

- **File:** `simulator/vector_artifacts.rs`
  - **Owns:** Vector manifest and byte-fixture well-formedness checks, and the Welcome wire fixture's unwrap through
    the real peeler with both NIP-44 layers on the extended length prefix (#2335).

## Rules

- Use a fixed seed for generated test families.
- Promote a generated failure into a vector when it becomes a regression case.
- Update `../SCENARIOS.md` or `../PROPERTY_TESTS.md` when adding a scenario, generated family, or property-test
  invariant.
- Keep harness tests at the `HarnessClient`/`TransportBus` level. Extend the harness API instead of reaching into engine
  internals.
- When an app journey needs an invitee to have joined, wait with `AppRuntimeHarness::await_invites_accepted`. One `tick`
  can run before the Welcome reaches its recipient, and `await_observable_settlement` never accepts an invite. A journey
  that checks the pending invite itself keeps its explicit `tick`.
- Keep default property-test counts fast. Use `conformance-slow` for the wider pass, with case counts chosen by test
  cost.
- A generated-family test must not rely only on successful execution. Pin deterministic replay/prefix behavior and
  prove that the strict oracle observes the operation or interaction the family claims to cover.
- Keep real process/container/VM tests explicit or ignored when their cost or external dependencies make them
  unsuitable for the ordinary crate test. Document the exact manual command and artifact path.

## Verification

```sh
cargo test -p cgka-conformance-simulator --test <harness> [<module>::]  # the harness/module you changed
just simulator-smoke                                     # PR-lane selection
```

`--features conformance-slow` is the pre-release pass; run it locally only when asked.
