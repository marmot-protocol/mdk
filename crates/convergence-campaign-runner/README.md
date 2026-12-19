# convergence-campaign-runner

Operating-system-level convergence campaigns for Marmot: OCI containers, network namespaces and faults, process and
host restarts, disk pressure, and mixed participant builds. Use it when a convergence
question needs real sockets, separate participant images, or network-namespace isolation that the in-process
[`cgka-conformance-simulator`](../cgka-conformance-simulator/) cannot represent.

The simulator defines canonical scenarios, the black-box node protocol, and the oracle; this crate only runs them in a
wider environment. For when *not* to use containers, read
[`RUNNING_CAMPAIGNS.md`](../cgka-conformance-simulator/RUNNING_CAMPAIGNS.md); for large seed/case matrices and
promotion rules, read [`SCALING_CAMPAIGNS.md`](../cgka-conformance-simulator/SCALING_CAMPAIGNS.md). The full operator
contract, backend boundary, and artifact posture are in
[`docs/marmot-architecture/distributed-convergence-campaigns.md`](../../docs/marmot-architecture/distributed-convergence-campaigns.md).

## Binaries

- `cgka-distributed-campaign` — the campaign CLI (below).
- `cgka-conformance-node` — participant process inside campaign containers.
- `cgka-conformance-relay` — campaign-only relay plus loopback proxy. These use real sockets, so they live here rather
  than in the deterministic simulator. The relay answers NIP-11 requests with the same production-shaped document
  (NIP-77, `max_limit` 500) the in-process and process routes' relays serve, so app recovery sweeps see the same
  relay limits on every route.

## Running a campaign

A versioned YAML or JSON manifest selects a container backend (`docker` or `podman`) for distributed
campaign runs.

```sh
docker build -f Dockerfile.convergence-campaign -t marmot-conformance:local .

cargo run -p convergence-campaign-runner --bin cgka-distributed-campaign -- validate campaign.yaml
cargo run -p convergence-campaign-runner --bin cgka-distributed-campaign -- plan campaign.yaml
cargo run -p convergence-campaign-runner --bin cgka-distributed-campaign -- doctor campaign.yaml
cargo run -p convergence-campaign-runner --bin cgka-distributed-campaign -- run campaign.yaml
```

`validate` checks the manifest and pinned scenario bytes without side effects (`--require-mixed-builds` demands at
least two participant builds). `plan` prints the normalized argv execution plan, `doctor` checks that the container
runtime is executable, and only `run` performs external mutation. Container manifests require
`NAME@sha256:DIGEST` image references unless they deliberately set `allow_mutable_image_references: true`, which
marks the evidence as not digest-pinned.

### Scenario inputs

The scenario path may contain raw canonical Scenario IR or a `GeneratedScenarioInputV1` saved by the simulator report
runner. Generated inputs pin both their exact envelope digest and their resolved canonical-IR digest. Container runs
resolve the selected IR in memory and record the digest of the post-lowering IR they execute; manifest-declared host
crashes add deterministic process lifecycle steps.

## Safety posture

- Commands are always built as argv arrays. Manifests never contain shell fragments, credentials, key material,
  plaintext application payloads, or public relay endpoints. Campaign artifacts are written with owner-only modes.
- A container manifest must record `allow_cleartext_isolated_relay: true` before the runner enables the cleartext test
  hop to its relay. The proxy binds loopback and can dial only the fixed `marmot-campaign-relay` alias the runner
  assigns to its relay on the isolated OCI network; it resolves and pins that alias and rejects addresses outside an
  RFC 1918 or IPv6 unique-local network. This exception is never a general-purpose or production relay dial path.
- Every container invocation acquires a unique resource lease. Relay and network names include that unguessable run
  component, so setup failure and cleanup can never target a concurrent campaign that chose the same operator
  namespace.
- The relay's reversible visibility control uses an owner-only ephemeral directory and opaque run-local event tokens;
  campaign evidence retains no Nostr event ids.

## Execution lanes and resource budgets

Scheduled lanes use the same binary to collect and enforce resource evidence against reviewed policies in
[`lanes/`](lanes/). Lanes are `nightly`, `weekly_manual`, and `release_hardening`.

- `lane <lane>` prints or privately writes a lane's reviewed policy.
- `observe-step --name <name> --output <step.json> -- <argv...>` runs one trusted workflow command, preserves its
  ordinary output, and writes a private step record.
- `collect-observation` combines step records with final artifact and working-directory sizes into
  `observed-usage.v1.json`.
- `check-budget <lane> <observation>` fails when observed usage exceeds the lane's budget.

The nightly workflow retains these files under `target/cgka-nightly-lane-evidence`; weekly/manual and
release-hardening runs use `target/cgka-hardening-lane-evidence`. Release manifests must keep `output_dir` disjoint from
the retained weekly, adversarial, and distributed-container artifact roots; nested roots are rejected to prevent
double-counting.

## Release hardening evidence

Release hardening takes an exact lowercase 40-character ancestor commit rather than an operator-authored mutable image
tag. The workflow builds the current and ancestor campaign images from their exact source trees, resolves both to local
`sha256:<image-id>` references, and uses `materialize-release-campaign` to write the shared four-party cross-route
scenario plus its mixed-build manifest.

`assemble-release-evidence` then joins the reviewed claim under [`release-claims/`](release-claims/) to the completed
normalized manifest, successful command receipt, strict public process oracle, lane observation, budget evaluation, and
required step records. It copies privacy-safe inputs into one owner-only bundle tree and writes a validation record
containing only the canonical scenario and raw process-report digests, not their payload-bearing bytes.
`check-evidence` then verifies every bundled SHA-256 digest. A bundle is evidence for its exact source and baseline
revisions only; it is not a universal convergence claim. `just convergence-release-hardening-lane <manifest>` runs the
whole lane.

## Real-container tests

The default test run validates command construction and the process boundary without Docker. The real-container tests
are ignored because they need a Linux container daemon and the prebuilt image:

```sh
CGKA_CONVERGENCE_IMAGE=marmot-conformance:local \
  cargo test -p convergence-campaign-runner --test campaign -- container_runtime:: --ignored
```

The scheduled real-container lane runs both the network-shaping smoke and the shared four-party cross-route
checkpoint. Set `CGKA_DISTRIBUTED_ARTIFACTS_DIR` to an absolute path to retain the checkpoint's exact scenario,
normalized manifest, process report, and distributed receipt; without it, the test uses an
automatically deleted temporary directory:

```sh
CGKA_CONVERGENCE_IMAGE=marmot-conformance:local \
CGKA_DISTRIBUTED_ARTIFACTS_DIR="$PWD/target/cgka-distributed-container-evidence" \
  cargo test -p convergence-campaign-runner --test campaign \
    container_runtime::four_party_cross_route_recovery_containers_match_unified_route -- --ignored --exact
```

To also run the rolling classical-to-post-quantum automatic `ReInit` container upgrade test (zeroed maintenance windows under `test-policy-overrides`), build the opt-in test image and run with `--features test-policy-overrides`:

```sh
docker build -f Dockerfile.convergence-campaign \
  --build-arg CARGO_FEATURES=test-policy-overrides \
  -t marmot-conformance:local-fast .
CGKA_CONVERGENCE_FAST_IMAGE=marmot-conformance:local-fast \
  cargo test -p convergence-campaign-runner --features test-policy-overrides --test campaign \
    container_runtime::rolling_upgrade_classical_to_pq_containers_converge_on_reinit_successor -- --ignored --exact
```
