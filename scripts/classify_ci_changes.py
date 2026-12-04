#!/usr/bin/env python3
"""Classify changed paths for conservative CI job selection."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


LANES = (
    "run_full", "run_c", "run_conformance", "run_ios", "run_formal",
    "run_binaries", "run_hermes", "run_openclaw", "run_installers",
)

ROOT_BUILD_PATHS = {
    ".cargo/config.toml",
    ".config/nextest.toml",
    ".github/workflows/ci.yml",
    "Cargo.lock",
    "Cargo.toml",
    "Justfile",
    "rust-toolchain.toml",
}

# These Markdown files are executable assurance inputs, not documentation-only
# changes: simulator tests parse them and enforce their contents.
EXECUTABLE_MARKDOWN = {
    "integrations/openclaw/marmot/README.md",
    "crates/cgka-conformance-simulator/CONVERGENCE_ROUTE_MATRIX.md",
    "crates/cgka-conformance-simulator/MUTATION_MATRIX.md",
    "crates/cgka-conformance-simulator/PROTOCOL_DECISIONS.md",
}

EXECUTABLE_MARKDOWN_PREFIXES = (
    "crates/marmot-markdown/tests/golden/",
)

C_WORKSPACE_CRATES = {
    "cgka-engine",
    "fs-private",
    "media-store",
    "marmot-account",
    "marmot-app",
    "marmot-c",
    "marmot-forensics",
    "marmot-markdown",
    "marmot-observability",
    "marmot-markdown-ast",
    "marmot-pairing",
    "marmot-session",
    "nostr-directory",
    "marmot-uniffi",
    "storage-sqlite",
    "traits",
    "transport-nostr",
    "transport-nostr-adapter",
    "transport-nostr-peeler",
}

C_PRECHECK_PATHS = {
    ".cargo/config",
    ".cargo/config.toml",
    ".github/workflows/c-bindings.yml",
    ".github/workflows/ci.yml",
    "Cargo.lock",
    "Cargo.toml",
    "crates/marmot-c/API-GUIDE.md",
    "crates/marmot-uniffi/API-GUIDE.md",
    "rust-toolchain.toml",
    "scripts/check_binding_docs.py",
    "scripts/check_c_binding_parity.py",
    "scripts/classify_ci_changes.py",
    "scripts/classify_release_impact.py",
    "scripts/install-odin.sh",
}
C_PRECHECK_CRATES = {"marmot-c", "marmot-uniffi", "marmot-uniffi-macros"}

CONFORMANCE_WORKSPACE_CRATES = {
    "cgka-conformance-simulator",
    "cgka-engine",
    "convergence-campaign-runner",
    "fs-private",
    "media-store",
    "marmot-account",
    "marmot-app",
    "marmot-forensics",
    "marmot-markdown",
    "marmot-observability",
    "marmot-markdown-ast",
    "marmot-pairing",
    "marmot-session",
    "nostr-directory",
    "storage-sqlite",
    "traits",
    "transport-nostr",
    "transport-nostr-adapter",
    "transport-nostr-peeler",
}

IOS_WORKSPACE_CRATES = {
    "cgka-engine",
    "fs-private",
    "media-store",
    "marmot-account",
    "marmot-forensics",
    "marmot-session",
    "marmot-uniffi",
    "storage-sqlite",
    "traits",
}

INDEPENDENT_WORKSPACE_CRATES = {
    "agent-connector",
    "agent-control",
    "cli",
}

CLASSIFIED_WORKSPACE_CRATES = (
    C_WORKSPACE_CRATES
    | CONFORMANCE_WORKSPACE_CRATES
    | IOS_WORKSPACE_CRATES
    | INDEPENDENT_WORKSPACE_CRATES
)

SPECIALIST_EXACT_PATHS = {
    ".github/workflows/bindings.yaml",
    ".github/workflows/bindings-profile.yml",
    ".github/workflows/bindings-profile-measurement.yml",
    ".github/workflows/convergence-hardening.yml",
    ".github/workflows/fuzz-nightly.yml",
    ".github/workflows/sanitizers-nightly.yml",
    ".github/workflows/simulator-nightly.yml",
    "Dockerfile.convergence-campaign",
    "crates/cgka-conformance-simulator/src/policy_cases.rs",
    "crates/cgka-conformance-simulator/tests/simulator/generated_policy_cases.rs",
    "crates/cgka-conformance-simulator/tests/simulator/policy_case_tamarin_drift.rs",
    "docs/marmot-architecture/convergence-constant-inventory.txt",
    "scripts/check_c_binding_parity.py",
    "scripts/check_campaign_toolchain.sh",
    "scripts/tests/test_campaign_toolchain.sh",
}

# These inputs affect plugin packaging/installers, not the native Rust binaries.
PLUGIN_ONLY_PREFIXES = (
    "integrations/hermes/",
    "integrations/openclaw/",
)
HERMES_PATHS = {
    "Dockerfile.hermes-marmot",
    "scripts/install-hermes-marmot.sh",
    "scripts/hermes_marmot_configure_gateway.py",
    "scripts/hermes_marmot_dev_setup.sh",
    "scripts/hermes_marmot_verify_persisted_config.sh",
    "scripts/hermes_marmot_deterministic_e2e.sh",
    "scripts/hermes_marmot_container_entrypoint.sh",
}

OPENCLAW_PATHS = {
    "Dockerfile.openclaw-marmot",
    "scripts/install-openclaw-marmot.sh",
    "scripts/openclaw_marmot_container_entrypoint.sh",
}

PLUGIN_ONLY_PATHS = HERMES_PATHS | OPENCLAW_PATHS | {"docker-compose.yml"}


def _is_documentation(path: str) -> bool:
    if path.startswith("vendor/"):
        return False

    executable_markdown = path in EXECUTABLE_MARKDOWN or path.startswith(
        EXECUTABLE_MARKDOWN_PREFIXES
    )
    return (
        (path.endswith(".md") and not executable_markdown)
        or path.startswith(".github/ISSUE_TEMPLATE/")
        or path.startswith(".github/PULL_REQUEST_TEMPLATE/")
        # The symlink that exposes `.agents/skills` to Claude Code. Skill
        # Markdown is covered above; other skill files fail open.
        or path == ".claude/skills"
    )


def _crate_name(path: str) -> str | None:
    parts = path.split("/", 2)
    if len(parts) >= 2 and parts[0] == "crates":
        return parts[1]
    return None


def _touches_crates(path: str, crates: set[str]) -> bool:
    return _crate_name(path) in crates


def _is_recognized_specialist_path(path: str) -> bool:
    return (
        _crate_name(path) in CLASSIFIED_WORKSPACE_CRATES
        or path in ROOT_BUILD_PATHS
        or path in SPECIALIST_EXACT_PATHS
        or path.startswith("fuzz/")
        or path.startswith("formal/tamarin/")
        or path.startswith("formal/pairing/")
        or path.startswith("formal/liveness/")
    )


def classify(paths: list[str], *, force_all: bool = False) -> dict[str, bool]:
    normalized = sorted({path.strip("/") for path in paths if path.strip("/")})
    if force_all or not normalized:
        return dict.fromkeys(LANES, True)

    if all(_is_documentation(path) for path in normalized):
        result = dict.fromkeys(LANES, False)
        result["run_c"] = "crates/marmot-c/API-GUIDE.md" in normalized
        return result

    core_paths = [
        path for path in normalized
        if not path.startswith(PLUGIN_ONLY_PREFIXES) and path not in PLUGIN_ONLY_PATHS
    ]
    run_full = any(not _is_documentation(path) for path in core_paths)

    workflow_changed = ".github/workflows/ci.yml" in normalized
    root_build_changed = any(path in ROOT_BUILD_PATHS for path in normalized)
    unclassified_path = any(
        not _is_documentation(path) and not _is_recognized_specialist_path(path)
        for path in core_paths
    )

    run_c = unclassified_path or workflow_changed or root_build_changed or any(
        _touches_crates(path, C_WORKSPACE_CRATES)
        or path == "scripts/check_c_binding_parity.py"
        for path in normalized
    )
    run_conformance = unclassified_path or workflow_changed or root_build_changed or any(
        _touches_crates(path, CONFORMANCE_WORKSPACE_CRATES)
        or path
        in {
            ".github/workflows/convergence-hardening.yml",
            ".github/workflows/simulator-nightly.yml",
            "Dockerfile.convergence-campaign",
            "scripts/check_campaign_toolchain.sh",
            "scripts/tests/test_campaign_toolchain.sh",
            "docs/marmot-architecture/convergence-constant-inventory.txt",
        }
        or path.startswith("formal/tamarin/")
        or path.startswith("formal/liveness/")
        for path in normalized
    )
    run_ios = unclassified_path or workflow_changed or root_build_changed or any(
        _touches_crates(path, IOS_WORKSPACE_CRATES)
        or path
        in {
            ".github/workflows/bindings.yaml",
            ".github/workflows/bindings-profile.yml",
            ".github/workflows/bindings-profile-measurement.yml",
        }
        for path in normalized
    )
    run_formal = unclassified_path or workflow_changed or any(
        path.startswith(("formal/tamarin/", "formal/pairing/"))
        or _crate_name(path) == "marmot-pairing"
        or path
        in {
            "Justfile",
            "crates/cgka-conformance-simulator/src/policy_cases.rs",
            "crates/cgka-conformance-simulator/tests/simulator/generated_policy_cases.rs",
            "crates/cgka-conformance-simulator/tests/simulator/policy_case_tamarin_drift.rs",
        }
        for path in normalized
    )

    plugin_contract_changed = unclassified_path or root_build_changed or any(
        _crate_name(path) in {"agent-control", "agent-connector"}
        or path == ".github/workflows/wn-agent-binaries.yml"
        for path in normalized
    )

    return {
        "run_full": run_full,
        "run_c": run_c,
        "run_conformance": run_conformance,
        "run_ios": run_ios,
        "run_formal": run_formal,
        "run_binaries": run_full,
        "run_hermes": plugin_contract_changed or any(
            path.startswith("integrations/hermes/")
            or path in HERMES_PATHS
            or path == "docker-compose.yml"
            for path in normalized
        ),
        "run_openclaw": plugin_contract_changed or any(
            path.startswith("integrations/openclaw/")
            or path in OPENCLAW_PATHS
            or path == "docker-compose.yml"
            for path in normalized
        ),
        "run_installers": unclassified_path or root_build_changed or any(
            path.startswith((
                "integrations/terminal-harness/", "integrations/claude/",
                "integrations/codex/", "integrations/pi/", "integrations/opencode/",
                "integrations/goose/",
            ))
            for path in normalized
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true", dest="force_all")
    parser.add_argument("--c-precheck", action="store_true")
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args()

    raw = sys.stdin.buffer.read()
    paths = [item.decode("utf-8") for item in raw.split(b"\0") if item]
    result = classify(paths, force_all=args.force_all)
    if args.c_precheck and not args.force_all:
        result["run_c"] = any(
            path in C_PRECHECK_PATHS
            or path.startswith(".github/actions/setup-odin/")
            or (_touches_crates(path, C_PRECHECK_CRATES) and not _is_documentation(path))
            for path in paths
        )
    output = "".join(f"{key}={str(value).lower()}\n" for key, value in result.items())
    if args.github_output is None:
        sys.stdout.write(output)
    else:
        with args.github_output.open("a", encoding="utf-8") as handle:
            handle.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
