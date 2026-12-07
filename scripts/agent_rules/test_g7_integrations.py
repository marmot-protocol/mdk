from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import g7_integrations as rules  # noqa: E402

NSEC = "nsec1" + "q" * 58

WORKSPACE = """
[workspace.dependencies]
agent-control = { path = "crates/agent-control" }
cgka-engine = { path = "crates/cgka-engine" }
marmot-terminal-harness = { path = "integrations/terminal-harness" }
workspace-hack = { path = "crates/workspace-hack" }
"""

SURFACE_TEST = """
const RUNTIME_IMPORTS: ReadonlyArray<readonly [string, readonly string[]]> = [
  ["openclaw/plugin-sdk/core", ["createChatChannelPlugin"]],
];
"""

SHA = 'actual="$(sha256sum "$dest" | awk \'{print $1}\')"\n'


class Tree:
    def __init__(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.root = Path(self._dir.name)

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def cleanup(self) -> None:
        self._dir.cleanup()


class G7Case(unittest.TestCase):
    def setUp(self) -> None:
        self.tree = Tree()
        self.addCleanup(self.tree.cleanup)
        self.tree.write("Cargo.toml", WORKSPACE)

    def assert_rule(self, errors: list[str], rule: str, count: int = 1) -> None:
        hits = [error for error in errors if f"[{rule}]" in error]
        self.assertEqual(len(hits), count, errors)


class ControlPlaneTests(G7Case):
    def test_protocol_crate_dependency_is_flagged(self) -> None:
        self.tree.write(
            "integrations/x/marmot/Cargo.toml",
            '[package]\nname = "wn-x"\n[dependencies]\nagent-control.workspace = true\n'
            "cgka-engine.workspace = true\n[dev-dependencies]\nnostr-sdk = \"1\"\n",
        )
        errors = rules.check_control_plane(self.tree.root)
        self.assert_rule(errors, "g7-control-plane-only", 2)
        self.assertIn("Cargo.toml:5:", errors[0])

    def test_allowed_crates_pass(self) -> None:
        self.tree.write(
            "integrations/x/marmot/Cargo.toml",
            '[package]\nname = "wn-x"\n[dependencies]\nmarmot-terminal-harness.workspace = true\nserde = "1"\n'
            "[dev-dependencies]\nworkspace-hack.workspace = true\n",
        )
        self.assertEqual(rules.check_control_plane(self.tree.root), [])

    def test_hermes_crypto_import_and_openclaw_nostr_package_are_flagged(self) -> None:
        self.tree.write("integrations/hermes/marmot/adapter.py", "import json\nfrom cryptography.hazmat import x\n")
        self.tree.write(
            "integrations/openclaw/marmot/package.json",
            json.dumps({"dependencies": {"nostr-tools": "2"}, "devDependencies": {"vitest": "4"}}),
        )
        errors = rules.check_control_plane(self.tree.root)
        self.assert_rule(errors, "g7-control-plane-only", 2)
        self.assertTrue(any("adapter.py:2:" in error for error in errors))


class InstallerTests(G7Case):
    def test_unbounded_curl_is_flagged_but_heredoc_and_bounded_curl_pass(self) -> None:
        self.tree.write(
            "scripts/install-x-marmot.sh",
            "usage() {\n  cat <<'USAGE'\n  curl -fsSL \"$u\" -o out\nUSAGE\n}\n"
            "curl -fsSL --max-time 60 \\\n  \"$u\" -o a\n"
            "curl -fsSL \"$u\" -o b\n" + SHA,
        )
        errors = rules.check_installers(self.tree.root)
        self.assertEqual(
            errors,
            [
                "scripts/install-x-marmot.sh:8: curl without --max-time; an installer must not hang "
                "on a stalled download [g7-installer-curl-timeout]"
            ],
        )

    def test_download_without_sha256_is_flagged(self) -> None:
        self.tree.write("scripts/install-wn-agent.sh", "curl -fsSL --max-time 9 \"$u\" -o a\n")
        self.assert_rule(rules.check_installers(self.tree.root), "g7-installer-sha256")

    def test_gateway_restart_command_is_flagged_but_guidance_text_passes(self) -> None:
        self.tree.write(
            "scripts/install-x-marmot.sh",
            'echo "run: hermes gateway restart"\ncat <<EOF\n  openclaw gateway run\nEOF\n'
            "run hermes gateway restart\n",
        )
        errors = rules.check_installers(self.tree.root)
        self.assert_rule(errors, "g7-installer-no-gateway-restart")
        self.assertIn("install-x-marmot.sh:5:", errors[0])


class BackendSessionFlagTests(G7Case):
    def test_forbidden_session_flags_are_flagged(self) -> None:
        self.tree.write("integrations/claude/marmot/src/claude.rs", 'let a = ["--resume", "--continue"];\n')
        self.tree.write("integrations/goose/marmot/src/goose.rs", 'args.push("--name".to_owned());\n')
        errors = rules.check_backend_session_flags(self.tree.root)
        self.assert_rule(errors, "g7-backend-session-flags")
        self.assertIn("claude.rs:1:", errors[0])


class HermesPluginTests(G7Case):
    def test_test_files_and_secret_fixtures_are_flagged(self) -> None:
        self.tree.write("integrations/hermes/marmot/adapter.py", "x = 1\n")
        self.tree.write("integrations/hermes/marmot/test_adapter.py", "x = 1\n")
        self.tree.write("integrations/hermes/marmot/doctor.py", f"KEY = '{NSEC}'\n")
        errors = rules.check_hermes_plugin(self.tree.root)
        self.assert_rule(errors, "g7-hermes-plugin-runtime-only", 2)

    def test_runtime_files_pass(self) -> None:
        self.tree.write("integrations/hermes/marmot/adapter.py", "x = 1\n")
        self.tree.write("integrations/hermes/tests/marmot/test_adapter.py", f"KEY = '{NSEC}'\n")
        self.assertEqual(rules.check_hermes_plugin(self.tree.root), [])


class OpenClawTests(G7Case):
    def setUp(self) -> None:
        super().setUp()
        base = "integrations/openclaw/marmot"
        self.tree.write(
            f"{base}/package.json",
            json.dumps({"devDependencies": {"openclaw": "2026.1.2"}, "peerDependencies": {"openclaw": ">=2026.1.2"}}),
        )
        self.tree.write(f"{base}/test/plugin-sdk-surface.test.ts", SURFACE_TEST)
        self.tree.write(
            f"{base}/src/channel.ts",
            'import type { X } from "openclaw/plugin-sdk/channel-contract";\n'
            'import {\n  createChatChannelPlugin,\n  type OpenClawConfig,\n} from "openclaw/plugin-sdk/core";\n',
        )
        self.tree.write(f"{base}/src/outbound.ts", "await client.sendMedia(x);\n")
        self.tree.write(f"{base}/doctor-contract-api.ts", "export const stateMigrations = [];\n")

    def test_clean_plugin_passes(self) -> None:
        self.assertEqual(rules.check_openclaw(self.tree.root), [])

    def test_unpinned_runtime_import_and_stale_pin_are_flagged(self) -> None:
        self.tree.write(
            "integrations/openclaw/marmot/src/channel.ts",
            'import { jsonResult } from "openclaw/plugin-sdk/core";\n',
        )
        errors = rules.check_openclaw(self.tree.root)
        self.assert_rule(errors, "g7-openclaw-sdk-surface", 2)
        self.assertTrue(any("src/channel.ts:1: runtime import jsonResult" in error for error in errors))
        self.assertTrue(any("plugin-sdk-surface.test.ts:3:" in error for error in errors))

    def test_doctor_runtime_import_private_loader_and_direct_send_media_are_flagged(self) -> None:
        base = "integrations/openclaw/marmot"
        self.tree.write(f"{base}/doctor-contract-api.ts", 'import { a } from "openclaw/plugin-sdk/core";\n')
        self.tree.write(f"{base}/src/history.ts", 'const l = "../node_modules/openclaw/dist/plugins/loader.js";\n')
        self.tree.write(f"{base}/src/dispatch.ts", "await client.sendMedia(x);\n")
        errors = rules.check_openclaw(self.tree.root)
        self.assert_rule(errors, "g7-openclaw-doctor-contract-imports")
        self.assert_rule(errors, "g7-openclaw-private-loader")
        self.assert_rule(errors, "g7-openclaw-send-media")

    def test_floating_sdk_pin_is_flagged(self) -> None:
        self.tree.write(
            "integrations/openclaw/marmot/package.json",
            json.dumps({"devDependencies": {"openclaw": "^2026.1.2"}, "peerDependencies": {"openclaw": ">=2026.1.2"}}),
        )
        self.assert_rule(rules.check_openclaw(self.tree.root), "g7-openclaw-sdk-pinned")


class LayoutTests(G7Case):
    def write_harness(self, runtime: str) -> None:
        self.tree.write(f"integrations/{runtime}/marmot/README.md", "# x\n")
        self.tree.write(
            f"integrations/{runtime}/marmot/Cargo.toml",
            "[dependencies]\nmarmot-terminal-harness.workspace = true\n",
        )
        self.tree.write(f"integrations/{runtime}/marmot/tests/e2e_connector.rs", "")
        self.tree.write(f"integrations/{runtime}/marmot/tests/test_installer.sh", "")

    def test_fully_wired_harness_passes(self) -> None:
        self.write_harness("zed")
        self.tree.write("Justfile", "zed-installer-test:\n    x\n\nzed-dev-e2e-connector:\n    y\n")
        self.tree.write(".github/workflows/ci.yml", "  integrations/terminal-harness/tests/test_installer.sh zed\n")
        self.tree.write("scripts/classify_ci_changes.py", 'PATHS = ("integrations/zed/",)\n')
        self.tree.write("scripts/install-zed-marmot.sh", "")
        self.assertEqual(rules.check_layout(self.tree.root), [])

    def test_unwired_harness_and_misplaced_integration_are_flagged(self) -> None:
        self.write_harness("zed")
        self.tree.write("integrations/foo/plugin/main.py", "")
        errors = rules.check_layout(self.tree.root)
        self.assert_rule(errors, "g7-integration-layout")
        self.assert_rule(errors, "g7-harness-wiring", 5)


if __name__ == "__main__":
    unittest.main()
