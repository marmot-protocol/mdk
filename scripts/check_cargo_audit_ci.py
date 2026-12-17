#!/usr/bin/env python3
"""Fail closed when the CI cargo-audit gate no longer enforces repository policy."""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path


class PolicyError(ValueError):
    """The workflow no longer satisfies the cargo-audit policy."""


APPROVED_ADVISORY_IGNORES = ["RUSTSEC-2024-0384"]
APPROVED_AUDIT_CONFIG = {"advisories": {"ignore": APPROVED_ADVISORY_IGNORES}}


def _mapping_key(line: str, indent: int) -> str | None:
    pattern = rf"^ {{{indent}}}(?P<key>[A-Za-z0-9_-]+|'[^']+'|\"[^\"]+\")\s*:\s*(?:#.*)?$"
    match = re.match(pattern, line)
    if match is None:
        return None
    return match.group("key").strip("'\"")


def _job_block(workflow: str, job_name: str) -> str:
    lines = workflow.splitlines()
    start = next(
        (index for index, line in enumerate(lines) if _mapping_key(line, 2) == job_name),
        None,
    )
    if start is None:
        raise PolicyError(f"missing required {job_name} job")
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if _mapping_key(lines[index], 2) is not None:
            end = index
            break
    return "\n".join(lines[start:end])


_BLOCK_FIELD = re.compile(
    r"""(?P<key>[A-Za-z0-9_-]+|'[A-Za-z0-9_-]+'|"[A-Za-z0-9_-]+")[ \t]*:[ \t]*"""
)


def _check_audit_fields(job: str) -> None:
    unsupported_layout = (
        "rust-audit job and steps must use block mappings with simple keys "
        "to enforce the continue-on-error policy"
    )
    job_indent = steps_indent = step_field_indent = None
    in_steps = False
    for line in job.splitlines()[1:]:
        content = line.lstrip()
        if not content or content.startswith("#"):
            continue
        field = line.lstrip(" ")
        indent = len(line) - len(field)
        if indent <= 2:
            raise PolicyError(unsupported_layout)
        if job_indent is None:
            job_indent = indent

        if (
            in_steps
            and (steps_indent is None or indent == steps_indent)
            and (field == "-" or field.startswith("- "))
        ):
            steps_indent = indent
            field = field[1:].lstrip(" ")
            if not field or field.startswith("#"):
                step_field_indent = None
                continue
            step_field_indent = len(line) - len(field)
        elif indent == job_indent:
            in_steps = False
        elif not in_steps:
            continue
        elif steps_indent is None or indent <= steps_indent:
            raise PolicyError(unsupported_layout)
        elif step_field_indent is None:
            step_field_indent = indent
        elif indent != step_field_indent:
            continue

        match = _BLOCK_FIELD.match(field)
        if match is None:
            raise PolicyError(unsupported_layout)
        key = match.group("key").strip("'\"").lower()
        if key == "if":
            raise PolicyError("rust-audit job and steps must not have an if condition except the warm-mode skip")
        if key == "continue-on-error":
            raise PolicyError("rust-audit job and steps must not use continue-on-error")
        if not in_steps and key == "steps":
            value = field[match.end():]
            if value and not value.startswith("#"):
                raise PolicyError(unsupported_layout)
            in_steps = True
            steps_indent = step_field_indent = None


def validate(workflow_path: Path, audit_config_path: Path) -> None:
    if not audit_config_path.is_file():
        raise PolicyError(f"missing repository audit.toml: {audit_config_path}")

    try:
        audit_config = tomllib.loads(audit_config_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        raise PolicyError(f"invalid repository audit.toml: {error}") from error
    if audit_config != APPROVED_AUDIT_CONFIG:
        raise PolicyError(
            "audit.toml must exactly match the approved policy: "
            f"{APPROVED_AUDIT_CONFIG}"
        )

    workflow = workflow_path.read_text(encoding="utf-8")
    job = _job_block(workflow, "rust-audit")
    job = re.sub(
        r"(?m)^" + re.escape(
            "    if: >-\n"
            "      (success() && (needs.changes.outputs.ci_mode != 'warm'))\n"
            "      || (!cancelled() && github.event_name != 'pull_request' && inputs.canary_partitions)\n"
        ) + r"(?=    \S)",
        "",
        job,
        count=1,
    )
    _check_audit_fields(job)

    if "uses: actions/checkout@" not in job:
        raise PolicyError("rust-audit job must check out the repository")
    if "rustup toolchain install" not in job or "cargo --version" not in job:
        raise PolicyError("rust-audit job must install and activate the repository Rust toolchain")
    if "tool: cargo-audit@0.22.1" not in job:
        raise PolicyError("rust-audit job must install cargo-audit@0.22.1")
    if re.search(r"(?m)^\s*working-directory:", job):
        raise PolicyError("rust-audit must run at the repository root so .cargo/audit.toml is loaded")

    commands = re.findall(r"(?m)^\s*run:\s*(.*?)\s*$", job)
    audit_commands = [command for command in commands if re.search(r"\bcargo\b.*\baudit\b", command)]
    if audit_commands != ["cargo --locked audit"]:
        raise PolicyError(
            "rust-audit command must be exactly 'cargo --locked audit' so Cargo.lock is immutable, "
            "repository-root .cargo/audit.toml is loaded, and an unignored advisory exits nonzero"
        )


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    try:
        validate(
            repo_root / ".github" / "workflows" / "ci.yml",
            repo_root / ".cargo" / "audit.toml",
        )
    except (OSError, PolicyError) as error:
        print(f"cargo-audit CI policy check failed: {error}", file=sys.stderr)
        return 1
    print("cargo-audit CI policy check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
