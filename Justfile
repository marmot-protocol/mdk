set shell := ["bash", "-cu"]

diagnostics-features := "marmot-app/otlp-export,marmot-uniffi/otlp-export,marmot-c/otlp-export,wn-cli/otlp-export,agent-connector/otlp-export,marmot-app/product-analytics-export,marmot-uniffi/product-analytics-export,marmot-c/product-analytics-export,wn-cli/product-analytics-export,agent-connector/product-analytics-export,marmot-app/app-performance-telemetry,marmot-uniffi/app-performance-telemetry,marmot-c/app-performance-telemetry,wn-cli/app-performance-telemetry,agent-connector/app-performance-telemetry"
test-features := "wn-cli/test-policy-overrides,cgka-engine/test-policy-overrides,cgka-engine/test-crash-hooks"
# The post-quantum feature on every crate whose tests it gates, with the
# Canary's test features that apply to them and the app's device-pairing
# harness. The engine's feature is on by default since #3973; the session's
# and app's only turn on their PQ-gated tests, which run separately from
# `test-features`.
pq-test-features := "cgka-engine/pq-ciphersuites-experimental,marmot-session/pq-ciphersuites-experimental,marmot-app/pq-ciphersuites-experimental,cgka-engine/test-policy-overrides,cgka-engine/test-crash-hooks,marmot-app/test-policy-overrides"
pq-simulator-filter := "test(/::pq_simulator::/)"
simulator-dedicated-filter := "not (binary(convergence_verification) & not test(/^route_assurance::/) & not test(/^semantic_reduction::/)) and not binary(process_orchestrator)"
simulator-smoke-filter := simulator-dedicated-filter + " and not (binary(simulator) & (test(=canonical_scenarios::convergence_chaos_family_generates_specs_with_semantic_expectations) | test(=canonical_scenarios::convergence_chaos_family_seed_changes_scenarios) | test(=canonical_scenarios::convergence_e2e_delivery_family_runs_generated_variants) | test(=canonical_scenarios::bounded_convergence_pressure_family_settles_every_seeded_permutation)))"

simulator-process-filter := "test(=engine_app_runtime_and_process_adapters_reach_equivalent_public_state) | test(=process_kill_disconnect_reconnect_and_restart_agree_with_uninterrupted_execution) | test(=four_party_cross_route_recovery_app_runtime_matches_unified_route) | test(=four_party_cross_route_recovery_processes_match_unified_route)"

default:
    @just --list

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all --check

build: build-default build-otlp

build-default:
    cargo build --workspace --all-targets

build-otlp:
    cargo build --workspace --all-targets --features {{diagnostics-features}}

check: check-default check-otlp

check-default:
    RUSTFLAGS='-D warnings' cargo check --workspace --all-targets

check-otlp:
    RUSTFLAGS='-D warnings' cargo check --workspace --all-targets --features {{diagnostics-features}}

# The same two lint passes as GitHub CI's rust-clippy job. `--all-features`
# covers the OTLP and analytics exporters and the feature-gated test targets.
clippy: clippy-default clippy-all-features

clippy-default:
    cargo clippy --workspace --all-targets --locked -- -D warnings

clippy-all-features:
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Compile the browser-capable library boundary. The target and a WASM-capable
# C compiler must already be installed; override CC_wasm32_unknown_unknown
# when the system clang does not advertise a wasm32 backend.
wasm-check:
    RUSTFLAGS='-D warnings' CC_wasm32_unknown_unknown="${CC_wasm32_unknown_unknown:-clang}" cargo build --locked --target wasm32-unknown-unknown -p cgka-traits -p cgka-engine -p transport-nostr-peeler

# Compile-check marmot-uniffi for Android arm64-v8a without full NDK packaging.
# Requires the aarch64-linux-android Rust target and Android NDK
# (ANDROID_NDK_HOME / ANDROID_NDK_ROOT, or an installed NDK under ANDROID_HOME/ndk).
android-check:
    #!/usr/bin/env bash
    set -euo pipefail
    ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${NDK_HOME:-}}}"
    if [[ -z "$ndk" ]]; then
        sdk_root="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
        if [[ -n "$sdk_root" && -d "$sdk_root/ndk" ]]; then
            ndk="$(find "$sdk_root/ndk" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"
        fi
    fi
    if [[ -z "$ndk" || ! -d "$ndk/toolchains/llvm/prebuilt" ]]; then
        echo "error: Android NDK not found (set ANDROID_NDK_HOME or ANDROID_NDK_ROOT)" >&2
        exit 1
    fi
    case "$(uname -s)" in
        Linux) host_tag="linux-x86_64" ;;
        Darwin) host_tag="$(basename "$(find "$ndk/toolchains/llvm/prebuilt" -mindepth 1 -maxdepth 1 -type d -name 'darwin-*' | sort | tail -n 1)")" ;;
        *) echo "error: unsupported host OS for android-check: $(uname -s)" >&2; exit 1 ;;
    esac
    toolchain_bin="$ndk/toolchains/llvm/prebuilt/$host_tag/bin"
    clang="$toolchain_bin/aarch64-linux-android26-clang"
    if [[ ! -x "$clang" ]]; then
        echo "error: Android clang not found: $clang" >&2
        exit 1
    fi
    CC_aarch64_linux_android="$clang" \
    AR_aarch64_linux_android="$toolchain_bin/llvm-ar" \
    RANLIB_aarch64_linux_android="$toolchain_bin/llvm-ranlib" \
    CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$clang" \
    CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$toolchain_bin/llvm-ar" \
    RUSTFLAGS='-D warnings' \
    cargo check --locked --target aarch64-linux-android -p marmot-uniffi

test: test-default test-otlp

test-default:
    cargo nextest run --workspace --features {{test-features}}
    cargo test --workspace --doc

test-otlp:
    cargo nextest run --workspace --features {{diagnostics-features}},{{test-features}}

# Message latency boundaries, abrupt exits, caller cancellation, and replay recovery.
test-message-journeys:
    cargo nextest run -p marmot-app -p marmot-uniffi --features marmot-app/test-policy-overrides -E 'test(message_journey) | test(unavailable_send_retries_the_exact_event_after_transport_recovers) | test(connectivity_restored_wakes_a_retained_send_before_the_retry_timer) | test(connectivity_restored_during_reconnect_wakes_the_retained_send)'

# Rank the tests that failed an attempt in recent Canary runs, from the
# JUnit reports CI keeps for seven days. Needs an authenticated `gh`; caches
# each run, so a rerun fetches only new ones. See `--help` for options.
flake-report *args:
    python3 scripts/flake_report.py {{args}}

flake-report-contract:
    python3 scripts/test_flake_report.py

# Delete target/ (or CARGO_TARGET_DIR) once it passes 50 GB (MDK_TARGET_LIMIT_GB);
# the dev shell runs this on every entry. A running build or test keeps it.
target-size-guard *args:
    python3 scripts/target_size_guard.py {{args}}

# Remove this repository's ovnfs checkouts whose PR has merged and that hold no
# other work; for such a git worktree, delete its target/ and print the command
# that removes it. Needs an authenticated `gh`; `--dry-run` lists without deleting.
prune-checkouts *args:
    python3 scripts/prune_merged_checkouts.py {{args}}

checkout-hygiene-contract:
    python3 scripts/test_target_size_guard.py
    python3 scripts/test_prune_merged_checkouts.py

# Run a filter `count` times with no retries; the summary gives failed and
# passed iterations. Iterations run one after another, so load the machine
# by widening the filter and raising FLAKE_STRESS_THREADS (default num-cpus);
# the test groups in .config/nextest.toml still cap their binaries.
flake-stress package filter count="40" *args:
    cargo nextest run -p {{quote(package)}} -E {{quote(filter)}} --stress-count {{quote(count)}} --retries 0 --no-fail-fast --test-threads "${FLAKE_STRESS_THREADS:-num-cpus}" {{args}}

# Test every crate changed since `base` and every crate depending on one, with the Canary's test features;
# when a changed file names the PQ feature, also run the PQ crates among them with `pq-test-features`.
dependents-nextest base="origin/master":
    python3 scripts/dependents_nextest.py --base {{quote(base)}} --features {{test-features}} --pq-features {{pq-test-features}}

# Fail when a test file gains real-time waits (sleeps, or timeouts of a second
# or less) over scripts/test_timing_baseline.json. After removing waits, run
# it with `--update` to lock the lower counts in.
test-timing-ratchet *args:
    python3 scripts/check_test_timing_ratchet.py {{args}}
    python3 scripts/test_check_test_timing_ratchet.py

# Startup scaling benchmarks (mdk#1161, mdk#1413): builds stores with
# 0/10/100/1000 groups, 8/64-member rosters, and a message-heavy case;
# reports the SQLCipher database footprint, cold-reopens each, and prints
# stable `MDK_BENCH ...` lines separating chat-projection readiness from full
# account-command readiness. Release profile so timings reflect shipped code.
bench-startup:
    cargo test --release -p marmot-app-tests --test app -- startup_scaling:: --ignored --nocapture --test-threads=1

# Create-DM scaling benchmark: cold-starts an account holding 300 and 1000
# existing chats, times fresh one-peer DM creation, and prints stable
# `MDK_BENCH ...` lines with group-create stage averages.
bench-create-direct-message:
    cargo test --release -p marmot-app-tests --test app -- create_dm_scaling:: --ignored --nocapture --test-threads=1

# Founding-image critical-path benchmark (mdk#1485): reports no-image,
# typical-image, exact byte-limit, and stalled-Blossom rows. The successful
# rows include the prior serialized-path model and the new canonical-create
# response boundary as stable `MDK_BENCH ...` fields.
bench-group-image-create:
    cargo test --release -p marmot-app-tests --test app -- group_image_create:: --ignored --nocapture --test-threads=1

# Storage-format v1 -> v2 operational benchmark (mdk#1414). Builds a
# file-backed schema-v46 database with legacy Welcome-heavy rows, samples the
# database/WAL/SHM high-water mark across migration, bounded promotion, reopen,
# and explicit VACUUM, then prints one stable `MDK_BENCH ...` line. Override
# the default 512 rows with `MDK_STORAGE_OPS_ROWS=<count>`.
bench-storage-upgrade:
    cargo test --release -p storage-sqlite base::migrations::tests::storage_format_upgrade_benchmark -- --ignored --exact --nocapture --test-threads=1

# Media file store benchmark (mdk#2314 step 0). Times the encrypted media
# file format against today's SQLCipher retained
# attachment import and reads for 64 KiB, 1 MiB and 100 MiB bodies, and prints
# stable `MDK_BENCH media_store ...` lines. Override with
# `MDK_MEDIA_BENCH_SIZES=64K,1M`, `MDK_MEDIA_BENCH_ITERATIONS=<count>` and
# `MDK_MEDIA_BENCH_DIR=<dir>`.
bench-media-store:
    cargo run --release -p storage-sqlite --features media-store-benchmarks --example media_store_bench

# Idle reconciliation regression benchmark (mdk#1380). Builds one agent
# account with several joined groups, idles a long-lived inbound subscription
# over many compressed former-intervals, asserts the adaptive safety nets stay
# bounded, and prints stable `MDK_BENCH ...` lines for pass counts, per-pass
# latency, invite candidate rows, and the activity wake gap. Override the
# default 8 groups with `MDK_IDLE_RECONCILE_GROUPS=<count>`.
bench-idle-reconciliation:
    cargo test --release -p agent-connector --lib tests::bench_idle_reconciliation_scaling -- --ignored --exact --nocapture --test-threads=1

relay-up:
    docker compose up -d
    ./scripts/wait_for_relays.sh

relay-smoke:
    ./scripts/wait_for_relays.sh

relay-down:
    docker compose down -v

relay-logs:
    docker compose logs -f

hermes-dev-setup args="":
    ./scripts/hermes_marmot_dev_setup.sh {{args}}

hermes-dev-teardown args="":
    ./scripts/hermes_marmot_dev_teardown.sh {{args}}

hermes-dev-script-test:
    integrations/hermes/tests/marmot/test_dev_scripts.sh

[positional-arguments]
hermes-verify-persisted-config root="":
    ./scripts/hermes_marmot_verify_persisted_config.sh {{ if root == "" { "" } else { "--root \"$1\"" } }}

release-all version:
    ./scripts/cut-full-release.sh {{version}}

release-all-draft version:
    ./scripts/cut-full-release.sh --draft {{version}}

release-all-dry-run version:
    ./scripts/cut-full-release.sh --dry-run {{version}}

# One-click promotion of a verified SemVer RC (e.g. 0.20.0-rc.1) to a formal Stable cohort.
promote-rc rc_version override_version="" dry_run="false":
    #!/usr/bin/env bash
    set -euo pipefail
    args=(workflow run promote-release.yml --ref master -f "rc_version={{rc_version}}" -f "dry_run={{dry_run}}")
    if [ -n "{{override_version}}" ]; then
        args+=(-f "override_version={{override_version}}")
    fi
    gh "${args[@]}"

# Intentionally lightweight check for an initial version/docs-only release PR.
# GitHub CI owns compilation, tests, and artifact builds for this stage.
release-pr-preflight version:
    git diff --check
    ./scripts/check_agent_install_docs.sh
    ./scripts/cut-full-release.sh --dry-run {{version}}

release-wn-agent version:
    ./scripts/cut-wn-agent-release.sh {{version}}

release-wn-agent-dry-run version:
    ./scripts/cut-wn-agent-release.sh --dry-run {{version}}

hermes-bootstrap-test:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s integrations/hermes/tests/marmot -p 'test_bootstrap_agent.py'

hermes-phone-test-up:
    docker compose --profile hermes-phone-test up -d --build hermes-marmot-phone-test

hermes-phone-test-bootstrap:
    docker compose exec hermes-marmot-phone-test wn-agent bootstrap --qr --home /data/marmot-agent --socket /run/marmot-agent/wn-agent.sock --auth-token-file /data/marmot-agent/control.token

hermes-phone-test-logs:
    docker compose logs -f hermes-marmot-phone-test

hermes-phone-test-down:
    docker compose --profile hermes-phone-test down

hermes-phone-test-reset:
    docker compose --profile hermes-phone-test down -v

hermes-dev-smoke root="":
    #!/usr/bin/env bash
    set -euo pipefail
    root="{{root}}"
    if [ -z "$root" ]; then
        root="${HERMES_MARMOT_DEV_ROOT:-${TMPDIR:-/tmp}/hermes-marmot-test}"
    fi
    "$root/smoke-plugin.sh"

hermes-dev-e2e-deterministic root="":
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z "{{root}}" ]; then
        ./scripts/hermes_marmot_deterministic_e2e.sh
    else
        ./scripts/hermes_marmot_deterministic_e2e.sh --root "{{root}}"
    fi

hermes-dev-e2e-connector root="":
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z "{{root}}" ]; then
        ./scripts/hermes_marmot_connector_e2e.sh
    else
        ./scripts/hermes_marmot_connector_e2e.sh --root "{{root}}"
    fi

openclaw-dev-setup args="":
    ./scripts/openclaw_marmot_dev_setup.sh {{args}}

openclaw-dev-teardown args="":
    ./scripts/openclaw_marmot_dev_teardown.sh {{args}}

openclaw-dev-test:
    cd integrations/openclaw/marmot && pnpm install && pnpm typecheck && pnpm test

openclaw-host-compat-test:
    integrations/openclaw/marmot/test/openclaw-host-compat.sh

openclaw-dev-script-test:
    integrations/openclaw/marmot/test/dev-scripts.sh

# Fresh install and 0.11.0 upgrade of a plugin tarball through the real `openclaw` CLI.
# Packs the checkout when no tarball is given; args pass through (e.g. --host-version 2026.11.4).
openclaw-packaged-install-test *args:
    cd "{{invocation_directory()}}" && node "{{justfile_directory()}}/integrations/openclaw/marmot/test/packaged-install.ts" {{args}}

# Live release acceptance of a plugin tarball: local relay (Docker), wn-agent, wnd client, OpenClaw gateway.
openclaw-release-acceptance tarball *args:
    cargo build -p agent-connector --bin wn-agent -p wn-cli --bin wn --bin wnd
    cd "{{invocation_directory()}}" && node "{{justfile_directory()}}/integrations/openclaw/marmot/test/release-acceptance.ts" --tarball "{{tarball}}" {{args}}

claude-installer-test:
    integrations/claude/marmot/tests/test_installer.sh

claude-dev-e2e-connector:
    cargo test -p wn-claude --test e2e_connector -- --ignored --nocapture

codex-installer-test:
    integrations/codex/marmot/tests/test_installer.sh

codex-dev-e2e-connector:
    cargo test -p wn-codex --test e2e_connector -- --ignored --nocapture

opencode-installer-test:
    integrations/opencode/marmot/tests/test_installer.sh

opencode-dev-e2e-connector:
    cargo test -p wn-opencode --test e2e_connector -- --ignored --nocapture

pi-installer-test:
    integrations/pi/marmot/tests/test_installer.sh

pi-dev-e2e-connector:
    cargo test -p wn-pi --test e2e_connector -- --ignored --nocapture

goose-installer-test:
    integrations/goose/marmot/tests/test_installer.sh

wn-agent-installer-test:
    integrations/terminal-harness/tests/test_connector_only_installer.sh

goose-dev-e2e-connector:
    cargo test -p wn-goose --test e2e_connector -- --ignored --nocapture

agent-install-docs-gate:
    scripts/check_agent_install_docs.sh

install-example-sha256-gate:
    python3 scripts/check_install_example_sha256.py
    python3 scripts/test_install_example_sha256_gate.py

cargo-audit-policy-gate:
    python3 scripts/check_cargo_audit_ci.py
    python3 scripts/test_check_cargo_audit_ci.py

# Regenerate crates/workspace-hack after a dependency or feature change (see
# .config/hakari.toml). A new crate also needs
# `workspace-hack.workspace = true` under [dev-dependencies].
workspace-hack:
    cargo hakari generate

# Fail when a member does not take crates/workspace-hack as a dev-dependency.
# CI's `Rust audit` job also checks the crate is current with
# `cargo hakari generate --diff`, which needs cargo-hakari installed.
workspace-hack-gate:
    python3 scripts/check_workspace_hack_deps.py

ci-path-classifier-gate:
    python3 scripts/test_classify_ci_changes.py
    python3 scripts/test_ci_workflow_policy.py
    python3 scripts/test_dependents_nextest.py
    python3 scripts/test_with_verify_lock.py

openclaw-dev-smoke root="":
    #!/usr/bin/env bash
    set -euo pipefail
    root="{{root}}"
    if [ -z "$root" ]; then
        root="${OPENCLAW_MARMOT_DEV_ROOT:-${TMPDIR:-/tmp}/openclaw-marmot-test}"
    fi
    "$root/smoke-plugin.sh"

openclaw-dev-control-smoke root="":
    #!/usr/bin/env bash
    set -euo pipefail
    root="{{root}}"
    if [ -z "$root" ]; then
        root="${OPENCLAW_MARMOT_DEV_ROOT:-${TMPDIR:-/tmp}/openclaw-marmot-test}"
    fi
    "$root/control-smoketest.sh"

openclaw-dev-e2e-connector root="":
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z "{{root}}" ]; then
        ./scripts/openclaw_marmot_connector_e2e.sh
    else
        ./scripts/openclaw_marmot_connector_e2e.sh --root "{{root}}"
    fi

openclaw-phone-test-up:
    docker compose --profile openclaw-phone-test up -d --build openclaw-marmot-phone-test

openclaw-phone-test-bootstrap:
    docker compose exec openclaw-marmot-phone-test wn-agent bootstrap --qr --home /data/marmot-agent --socket /run/marmot-agent/wn-agent.sock --auth-token-file /data/marmot-agent/control.token

openclaw-phone-test-logs:
    docker compose logs -f openclaw-marmot-phone-test

openclaw-phone-test-down:
    docker compose --profile openclaw-phone-test down

openclaw-phone-test-reset:
    docker compose --profile openclaw-phone-test down -v

openclaw-gateway-up:
    docker compose --profile openclaw-gateway up -d --build openclaw-gateway

openclaw-gateway-bootstrap:
    @echo "openclaw-gateway runs offline (MARMOT_NO_DEFAULT_RELAYS=1, MARMOT_ACCOUNT_ID_HEX set); no bootstrap is needed."

openclaw-gateway-logs:
    docker compose logs -f openclaw-gateway

openclaw-gateway-down:
    docker compose --profile openclaw-gateway down

openclaw-gateway-reset:
    docker compose --profile openclaw-gateway down -v

e2e-test test="":
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z "{{test}}" ]; then
        MDK_E2E_REQUIRE_RELAYS=1 cargo nextest run -p wn-cli --test cli --features test-policy-overrides -E 'test(=real_local_relays_deliver_cli_messages_over_sdk_path)'
    else
        MDK_E2E_REQUIRE_RELAYS=1 cargo nextest run -p wn-cli --test cli --features test-policy-overrides "{{test}}"
    fi

conformance:
    cargo nextest run -p cgka-conformance-simulator
    cargo test -p cgka-conformance-simulator --doc

conformance-slow:
    cargo nextest run -p cgka-conformance-simulator --features conformance-slow

# Fast PR feedback: ordinary simulator coverage without dedicated verification
# binaries or the generated multi-minute reliability batches. Keep baseline
# process canaries and both cross-route regressions in PR CI; the complete
# serialized process suite runs in the nightly lane below.
simulator-smoke:
    nice -n 10 cargo nextest run -p cgka-conformance-simulator --locked --no-run
    python3 scripts/with_verify_lock.py --label simulator-smoke -- bash -euo pipefail -c 'cargo nextest run -p cgka-conformance-simulator --locked --profile ci -E "$1" && cargo nextest run -p cgka-conformance-simulator --test process_orchestrator --locked --profile ci -E "$2"' _ {{quote(simulator-smoke-filter)}} {{quote(simulator-process-filter)}}

# Complete generic simulator coverage for the nightly lane. Only the property
# target uses wider conformance-slow counts; a crate-wide feature build duplicates
# every linked test binary. Dedicated verification runs in later recipes.
simulator-full: simulator-filter-contract
    cargo nextest run -p cgka-conformance-simulator --locked --profile ci -E '{{simulator-dedicated-filter}} and not binary(proptest_invariants)'
    cargo nextest run -p cgka-conformance-simulator --features conformance-slow --test proptest_invariants --locked --profile ci

# Deliberately test-filtered: `test-policy-overrides` also switches the
# harness's default constructor to marmot-app's instant-settlement test
# default, so the crate must not run wholesale under this feature.
# Public app self-update journey with the maintenance quiet window and jitter zeroed.
simulator-fast-maintenance:
    cargo nextest run -p cgka-conformance-simulator --features test-policy-overrides --locked --profile ci --test app_runtime_journeys -E 'test(=app_runtime_interaction_journeys::public_app_11_manual_self_update_advances_every_member)'

# A direct message and a group, two co-admins firing together, upgrade to the
# post-quantum suite through the public app runtime (mdk#3976).
simulator-pq-auto-upgrade:
    cargo nextest run -p cgka-conformance-simulator --features pq-ciphersuites-experimental,test-policy-overrides --locked --profile ci --test app_runtime_journeys -E 'test(=app_reinit_auto_upgrade::public_app_reinit_auto_upgrade_moves_a_direct_message_and_a_group_to_one_post_quantum_successor)'

# Production-policy public app catalog, including explicitly ignored journeys.
app-stack-campaign out *args:
    python3 scripts/app_stack_campaign.py {{quote(out)}} {{args}}

app-stack-campaign-contract:
    python3 -m unittest discover -s scripts/tests -p 'test_app_stack_campaign.py'

# Prove that the generic nightly lane restores exactly the generated batches
# intentionally removed from the PR smoke lane.
simulator-filter-contract:
    #!/usr/bin/env bash
    set -euo pipefail
    work_dir="$(mktemp -d)"
    trap 'rm -rf "$work_dir"' EXIT
    list_tests() {
        jq -r '."rust-suites" | to_entries[] | .key as $suite | .value.testcases | to_entries[] | select(.value["filter-match"].status == "matches") | "\($suite)::\(.key)"' | sort
    }
    cargo nextest list -p cgka-conformance-simulator --locked --profile ci \
        -E '{{simulator-dedicated-filter}} and not binary(proptest_invariants)' --message-format json | list_tests >"$work_dir/full"
    cargo nextest list -p cgka-conformance-simulator --features conformance-slow --test proptest_invariants --locked --profile ci \
        --message-format json | list_tests >>"$work_dir/full"
    sort -o "$work_dir/full" "$work_dir/full"
    cargo nextest list -p cgka-conformance-simulator --locked --profile ci \
        -E '{{simulator-smoke-filter}}' --message-format json | list_tests >"$work_dir/smoke"
    comm -23 "$work_dir/full" "$work_dir/smoke" >"$work_dir/actual"
    printf '%s\n' \
        'cgka-conformance-simulator::simulator::canonical_scenarios::bounded_convergence_pressure_family_settles_every_seeded_permutation' \
        'cgka-conformance-simulator::simulator::canonical_scenarios::convergence_chaos_family_generates_specs_with_semantic_expectations' \
        'cgka-conformance-simulator::simulator::canonical_scenarios::convergence_chaos_family_seed_changes_scenarios' \
        'cgka-conformance-simulator::simulator::canonical_scenarios::convergence_e2e_delivery_family_runs_generated_variants' \
        >"$work_dir/expected"
    diff -u "$work_dir/expected" "$work_dir/actual"

# Full adversarial reliability gate: all catalog families, test-policy A/B,
# resource sweeps, sustained headline workloads, and the isolated process runner.
adversarial-reliability-ci:
    cargo nextest run -p cgka-conformance-simulator --features test-policy-overrides --test convergence_verification --locked -E 'test(/^adversarial_reliability_campaigns::/)'
    cargo test -p cgka-conformance-simulator --features test-policy-overrides --test convergence_verification --locked -- adversarial_reliability_campaigns:: --ignored
    cargo nextest run -p cgka-conformance-simulator --features test-policy-overrides --test convergence_verification --locked -E 'test(/^policy_sweeps::/)'
    cargo nextest run -p cgka-conformance-simulator --features test-policy-overrides --test simulator --locked -E 'test(=offline_catchup_family::test_override_reproduces_256_row_capacity_refetch)'
    rm -rf -- target/cgka-adversarial-reliability-ci
    cargo run -p cgka-conformance-simulator --features test-policy-overrides --bin cgka-conformance-campaign --locked -- --cases 1 --case-timeout-secs 300 --out target/cgka-adversarial-reliability-ci --storage file

# Independent convergence model, lifecycle/fairness, mutation adequacy, and
# protocol decision gates.
convergence-verification-ci:
    cargo nextest run -p cgka-conformance-simulator --test convergence_verification --locked -E 'test(/^route_assurance::/)'
    cargo nextest run -p cgka-conformance-simulator --test convergence_verification --locked -E 'test(/^independent_reference_model::/)'
    cargo nextest run -p cgka-conformance-simulator --test convergence_verification --locked -E 'test(/^lifecycle_model::/)'
    cargo nextest run -p cgka-conformance-simulator --test convergence_verification --locked -E 'test(/^mutation_adequacy::/)'
    cargo nextest run -p cgka-conformance-simulator --test convergence_verification --locked -E 'test(/^protocol_decision_gate::/)'
    just tla-liveness
    just tla-liveness-counterexample

# Validate the versioned execution-lane policy, all resource/retention/flake
# budgets, and the release evidence-bundle completeness contract.
convergence-lane-policy:
    cargo nextest run -p convergence-campaign-runner --test campaign --locked -E 'test(/^lane_policy::/)'

convergence-failure-corpus:
    cargo nextest run -p convergence-campaign-runner --test campaign --locked -E 'test(/^failure_corpus::/)'
    cargo nextest run -p cgka-conformance-simulator --test convergence_verification --locked -E 'test(/^semantic_reduction::/)'

# Run each post-fix regression through an independent exact selector. Nextest
# exits nonzero when a selector matches no tests, so renames and deletions fail
# closed instead of silently reporting a zero-test success.
focused-convergence-regressions:
    cargo nextest run -p cgka-engine --test engine --locked -E 'test(=fork_detection::restarted_committer_without_source_anchor_halts_through_convergence)'
    cargo nextest run -p cgka-engine --test engine --locked -E 'test(=fork_detection::verified_welcome_repair_survives_the_next_convergence_drain)'
    cargo nextest run -p cgka-engine --test engine --locked -E 'test(=record_write_atomicity::leave_persistence_failure_rolls_back_every_transactional_write)'
    # #1365's armed epoch gap: arming durable epoch-gap debt wakes the recovery runner with no later traffic. The
    # old owner's tick test went with the old owner (#2660 phase 4).
    cargo nextest run -p marmot-app --lib --locked -E 'test(=client::history_recovery::recovery_runner::host::tests::new_epoch_gap_reopens_covered_history_once_and_atomically)'
    cargo nextest run -p cgka-engine --test engine --locked -E 'test(=fork_detection::stale_commit_outside_rewind_horizon_is_not_treated_as_recoverable_fork)'

# Capability-level entry points used by the scheduled workflows. PR checks
# remain split into separately named steps for useful failure attribution.
convergence-nightly-lane: convergence-lane-policy convergence-failure-corpus simulator-full simulator-fast-maintenance simulator-pq-auto-upgrade adversarial-reliability-ci convergence-verification-ci
    cargo nextest run -p cgka-conformance-simulator --test process_orchestrator --locked
    cargo nextest run -p convergence-campaign-runner --locked

convergence-weekly-lane: convergence-nightly-lane
    rm -rf -- target/cgka-weekly-reliability
    cargo run -p cgka-conformance-simulator --features test-policy-overrides --bin cgka-conformance-campaign --locked -- --cases 4 --case-timeout-secs 300 --out target/cgka-weekly-reliability --storage file

# Current-build four-party route assurance with one additional durable reopen
# per reviewed transition boundary. Twelve cases cover the complete v1 catalog;
# larger counts repeat it under the same deterministic seed rotation. These
# production-policy runs intentionally omit test-policy-overrides.
cross-route-restart-campaign seed="0" cases="12" out="target/cross-route-restart-campaign":
    cargo run -p cgka-conformance-simulator --bin cgka-conformance-campaign --locked -- --family cross-route-restart-permutations/v1 --seed "{{seed}}" --cases "{{cases}}" --case-timeout-secs 300 --out "{{out}}" --storage file

# Exact/private-state companion. Process isolation is required because a
# panic-shaped engine failure in one case must not prevent later cases running.
cross-route-exact-restart-campaign seed="0" cases="12" out="target/cross-route-exact-restart-campaign":
    cargo run -p cgka-conformance-simulator --bin cgka-conformance-campaign --locked -- --family cross-route-exact-restart-permutations/v1 --seed "{{seed}}" --cases "{{cases}}" --case-timeout-secs 300 --out "{{out}}" --storage file

# A release run must name a reviewed mixed-build manifest rather
# than silently falling back to a current-build-only campaign.
convergence-release-hardening-lane manifest:
    just convergence-weekly-lane
    cargo run -p convergence-campaign-runner --bin cgka-distributed-campaign --locked -- validate "{{manifest}}" --require-mixed-builds
    cargo run -p convergence-campaign-runner --bin cgka-distributed-campaign --locked -- run "{{manifest}}"

# Builds the std-only audit with rustc alone, as the pull-request pre-check does,
# so it skips the simulator crate's build.
tracing-audit:
    ./scripts/check_tracing_audit.sh
    python3 scripts/test_check_tracing_audit.py

tamarin:
    @command -v tamarin-prover >/dev/null || { echo "error: tamarin-prover not found on PATH"; exit 127; }
    python3 -B -m unittest discover -s formal/tamarin -p 'test_*.py'
    @make -C formal/tamarin prove
    python3 -B -m unittest discover -s formal/pairing -p 'test_*.py'
    python3 formal/pairing/verify_pairing.py --out "${CARGO_TARGET_DIR:-target}/formal-pairing"

tamarin-interactive:
    @command -v tamarin-prover >/dev/null || { echo "error: tamarin-prover not found on PATH"; exit 127; }
    @make -C formal/tamarin interactive

# TLC v1.7.4 is pinned for reproducible lifecycle-model output. Override the
# downloaded jar with TLA2TOOLS_JAR=/path/to/tla2tools.jar when working offline;
# an explicit override is trusted as caller-supplied local tooling.
_tla-tools:
    #!/usr/bin/env bash
    set -euo pipefail
    jar="${TLA2TOOLS_JAR:-target/tla/tla2tools-v1.7.4.jar}"
    if [[ -n "${TLA2TOOLS_JAR:-}" ]]; then
        [[ -f "$jar" ]] || { echo "error: TLA2TOOLS_JAR does not exist: $jar" >&2; exit 1; }
        exit 0
    fi
    expected="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
    checksum() {
        if command -v sha256sum >/dev/null; then
            sha256sum "$1" | awk '{print $1}'
        else
            shasum -a 256 "$1" | awk '{print $1}'
        fi
    }
    if [[ ! -f "$jar" ]]; then
        mkdir -p "$(dirname "$jar")"
        tmp="$(mktemp "${jar}.tmp.XXXXXX")"
        trap 'rm -f "$tmp"' EXIT
        # Retry any failure, doubling the wait (1 s, 2 s, 4 s ...); none is scheduled after 300 s.
        curl --fail --location --silent --show-error \
            --connect-timeout 20 --max-time 300 \
            --retry 10 --retry-all-errors --retry-max-time 300 \
            https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar \
            --output "$tmp"
        actual="$(checksum "$tmp")"
        [[ "$actual" == "$expected" ]] || {
            echo "error: tla2tools v1.7.4 checksum mismatch: expected $expected, got $actual" >&2
            exit 1
        }
        mv "$tmp" "$jar"
        trap - EXIT
    fi
    actual="$(checksum "$jar")"
    [[ "$actual" == "$expected" ]] || {
        echo "error: tla2tools v1.7.4 checksum mismatch: expected $expected, got $actual" >&2
        exit 1
    }

tla-liveness: _tla-tools
    #!/usr/bin/env bash
    set -euo pipefail
    jar="${TLA2TOOLS_JAR:-target/tla/tla2tools-v1.7.4.jar}"
    mkdir -p target/tla/states
    python3 formal/liveness/verify_convergence_lifecycle.py --jar "$jar" \
        --out "${CARGO_TARGET_DIR:-target}/convergence-lifecycle"
    python3 formal/liveness/verify_device_linking.py --jar "$jar" \
        --out "${CARGO_TARGET_DIR:-target}/device-linking"
    python3 formal/liveness/verify_outbound_fanout.py --jar "$jar" \
        --out "${CARGO_TARGET_DIR:-target}/outbound-fanout"
    python3 formal/liveness/verify_inbound_recovery.py --jar "$jar" \
        --out "${CARGO_TARGET_DIR:-target}/inbound-recovery"
    python3 formal/liveness/verify_recovery_lane_scheduling.py --jar "$jar" \
        --out "${CARGO_TARGET_DIR:-target}/recovery-lane-scheduling"

tla-liveness-counterexample: _tla-tools
    #!/usr/bin/env bash
    set -euo pipefail
    jar="${TLA2TOOLS_JAR:-target/tla/tla2tools-v1.7.4.jar}"
    output="$(mktemp)"
    trap 'rm -f "$output"' EXIT
    mkdir -p target/tla/states
    if java -XX:+UseParallelGC -jar "$jar" -workers 1 -deadlock \
        -metadir target/tla/states \
        -config ConvergenceLifecycle.unfair.cfg \
        formal/liveness/ConvergenceLifecycle.tla >"$output" 2>&1; then
        cat "$output"
        echo "error: unfair lifecycle model unexpectedly satisfied admin progress" >&2
        exit 1
    fi
    cat "$output"
    grep -q 'Temporal properties were violated' "$output"

policy-casegen:
    @cargo run -p cgka-conformance-simulator --bin cgka-policy-casegen -- --format tamarin formal/tamarin/policy_cases.json

coverage:
    just coverage-traits
    just coverage-storage
    just coverage-engine
    just coverage-conformance

coverage-html:
    cargo llvm-cov -p cgka-conformance-simulator --test simulator --test proptest_invariants --ignore-filename-regex 'src/bin/' --html --open

coverage-traits:
    cargo llvm-cov -p cgka-traits --all-targets --summary-only

coverage-storage:
    cargo llvm-cov -p storage-sqlite --all-targets --summary-only

coverage-engine:
    cargo llvm-cov -p cgka-engine --all-targets --summary-only

coverage-conformance:
    cargo llvm-cov -p cgka-conformance-simulator --test simulator --test proptest_invariants --ignore-filename-regex 'src/bin/' --summary-only

coverage-conformance-html:
    cargo llvm-cov -p cgka-conformance-simulator --test simulator --test proptest_invariants --ignore-filename-regex 'src/bin/' --html --open

dead-code-audit:
    @rg -n '(allow|expect)\([^]]*dead_code' crates docs plans Cargo.toml || true

test-hygiene-gate:
    python3 scripts/check_test_hygiene.py
    python3 -B scripts/test_check_test_hygiene.py

# Every workspace member inherits the lint policy (`#[expect]` with a reason,
# never `#[allow]`), and escapes from clippy.toml bans only shrink.
lint-escape-gate:
    python3 scripts/check_lint_escapes.py
    python3 -B scripts/test_check_lint_escapes.py

# Rules that used to be AGENTS.md prose (scripts/agent_rules/); violations
# that predate the gate are baselined and only shrink.
agent-rules-gate:
    python3 -B scripts/check_agent_rules.py
    python3 -B scripts/test_check_agent_rules.py
    python3 -B -m unittest discover -s scripts/agent_rules -p 'test_*.py'

# Guard against retired legacy naming reappearing (see PR #725).
naming-gate:
    #!/usr/bin/env bash
    set -euo pipefail
    ./scripts/check_legacy_naming.sh
    is_milestone_path() {
        local lowercase
        lowercase="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
        [[ "$lowercase" == *milestone* ]]
    }
    is_milestone_path "docs/milestone-5/design.md"
    is_milestone_path "docs/design-milestone.md"
    is_milestone_path "docs/MileStone-6/design.md"
    ! is_milestone_path "docs/capability/design.md"
    tracked_milestone_paths=()
    while IFS= read -r -d '' path; do
        if is_milestone_path "$path"; then
            tracked_milestone_paths+=("$path")
        fi
    done < <(git ls-files -z)
    if (( ${#tracked_milestone_paths[@]} > 0 )); then
        echo "tracked paths must use capability names, not milestone names:" >&2
        printf '%s\n' "${tracked_milestone_paths[@]}" >&2
        exit 1
    fi

# Generate the C header from crates/marmot-c.
c-header:
    bash crates/marmot-c/c-header.sh

c-abi-write: c-header
    python3 scripts/classify_release_impact.py --c-abi write

# Build marmot-c and compile+run the C smoke test (valgrind when available).
c-smoke: c-header
    APP_PERFORMANCE_TELEMETRY=1 ./crates/marmot-c/c-smoke.sh

# Generate host bindings and run chat-screen DTO round trips (swift or kotlin).
# Requires swiftc, or kotlinc with MDK_KOTLIN_CLASSPATH containing its dependencies.
uniffi-projections-smoke language="swift":
    ./crates/marmot-uniffi/chat-projections-smoke.sh {{quote(language)}}

# Keep the C ABI covering the same marmot-uniffi command surface Swift and
# Kotlin get; deliberate omissions live in the script's allowlist.
c-parity-gate:
    python3 scripts/check_c_binding_parity.py

# Generate both complete API references and test the generator.
binding-docs-gate: c-header
    python3 scripts/check_binding_docs.py --with-c
    python3 scripts/classify_release_impact.py --c-abi check
    python3 scripts/test_check_binding_docs.py

uniffi-docs-gate:
    python3 scripts/check_binding_docs.py
    python3 scripts/test_check_binding_docs.py

# Unreleased entries live as fragments in each changelog.d/ (see AGENTS.md).
# Check the fragments, and that no CHANGELOG.md keeps an Unreleased section.
changelog-gate:
    python3 scripts/changelog.py check
    python3 scripts/test_changelog.py

# Unit tests for the PR commit-trailer validator (`scripts/check_pr_trailers.py`).
pr-trailers-contract:
    python3 scripts/test_check_pr_trailers.py

# Unit and synthetic-repo tests for the revert-only Bisect Agent (`scripts/bisect_agent/`).
bisect-agent-contract:
    python3 scripts/test_bisect_agent.py

# Unit and synthetic-repo tests for SemVer RC classification, publishing, and Stable promotion.
rc-release-contract:
    python3 scripts/test_rc_release.py

# Validate Local-Checks, Local-Review, and Release-Impact trailers on a branch.
pr-trailers-check base="origin/master" head="HEAD":
    python3 scripts/check_pr_trailers.py --base {{quote(base)}} --head {{quote(head)}}

# Release metadata PR: fold every changelog.d/ fragment into its CHANGELOG.md.
changelog-release version *changelogs:
    python3 scripts/changelog.py release {{version}} {{changelogs}}

# Exercise release build phases without compiling Rust or requiring platform SDKs.
binding-build-gate:
    python3 crates/marmot-uniffi/test-build-phases.py
    python3 crates/marmot-uniffi/test-android-artifact.py

# Keep convergence policy, resource, scheduler, and history-recovery constants
# attached to reviewed convergence-constant ledger entries.
convergence-ledger-gate:
    ./scripts/check_convergence_constant_ledger.sh

# Keep the distributed campaign image on the pinned toolchain.
campaign-toolchain-gate:
    ./scripts/check_campaign_toolchain.sh
    ./scripts/tests/test_campaign_toolchain.sh

# Prove the normal-build convergence policy pin (mdk#970). The broader test
# matrix explicitly enables test-policy-overrides; this target must not.
test-convergence-policy-pin:
    cargo test -p cgka-engine --test convergence_policy_pin --locked

# Run every test gated on a `pq-ciphersuites-experimental` feature (mdk#3974;
# the engine's is default, the session's and app's are not): the whole engine,
# session and app suites with it on, so
# a new gated test cannot be missed by a name filter (mdk#4233), and the
# simulator's PQ module. Builds first, then runs in a verify slot. CI's
# `pq-ciphersuites` job runs the same commands in slices.
test-pq-ciphersuites-experimental:
    nice -n 10 cargo nextest run --locked --no-run -p cgka-engine -p marmot-session -p marmot-app --features {{pq-test-features}}
    nice -n 10 cargo nextest run --locked --no-run -p cgka-conformance-simulator --features pq-ciphersuites-experimental --test simulator
    python3 scripts/with_verify_lock.py --label pq-ciphersuites -- bash -euo pipefail -c 'status=0; cargo nextest run --locked --profile ci --no-fail-fast -p cgka-engine -p marmot-session -p marmot-app --features "$1" || status=1; cargo nextest run --locked --profile ci -p cgka-conformance-simulator --features pq-ciphersuites-experimental --test simulator -E "$2" || status=1; exit "$status"' _ {{pq-test-features}} {{quote(pq-simulator-filter)}}

apple-privacy-gate:
    python3 crates/marmot-uniffi/test-apple-privacy.py

release-profile-gate:
    python3 crates/marmot-uniffi/test-release-profile.py

# Workspace-wide static gate: formatting, the script gates, CI's two clippy
# passes, and the release pin proof. Run it once for shared build-input or
# workflow changes; ordinary pushes use the scoped checks in AGENTS.md.
# GitHub CI invokes the static gates directly and runs the full test matrix.
fast-ci: fmt-check naming-gate test-hygiene-gate lint-escape-gate agent-rules-gate tracing-audit c-parity-gate uniffi-docs-gate changelog-gate pr-trailers-contract bisect-agent-contract rc-release-contract binding-build-gate convergence-ledger-gate campaign-toolchain-gate app-stack-campaign-contract agent-install-docs-gate install-example-sha256-gate cargo-audit-policy-gate workspace-hack-gate ci-path-classifier-gate flake-report-contract checkout-hygiene-contract test-timing-ratchet apple-privacy-gate release-profile-gate clippy test-convergence-policy-pin test-pq-ciphersuites-experimental

ci: fmt-check naming-gate test-hygiene-gate lint-escape-gate agent-rules-gate tracing-audit c-parity-gate binding-docs-gate changelog-gate pr-trailers-contract bisect-agent-contract rc-release-contract binding-build-gate convergence-ledger-gate campaign-toolchain-gate app-stack-campaign-contract agent-install-docs-gate install-example-sha256-gate cargo-audit-policy-gate workspace-hack-gate ci-path-classifier-gate flake-report-contract checkout-hygiene-contract test-timing-ratchet apple-privacy-gate release-profile-gate clippy test-convergence-policy-pin test-pq-ciphersuites-experimental test
