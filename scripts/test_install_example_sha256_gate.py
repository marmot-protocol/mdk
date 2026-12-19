#!/usr/bin/env python3
"""Regression tests for the download-to-shell install-example gate."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import check_install_example_sha256 as gate


class InstallExampleSha256GateTests(unittest.TestCase):
    def test_rejects_download_to_shell_pipeline(self) -> None:
        text = "curl -fsSL https://example.test/install.sh | bash\n"
        self.assertTrue(gate.find_download_to_shell_pipelines(text))

    def test_rejects_multiline_download_to_shell_pipeline(self) -> None:
        text = "wget -qO- \\\n  https://example.test/install.sh | sh\n"
        self.assertTrue(gate.find_download_to_shell_pipelines(text))

    def test_accepts_verified_local_download(self) -> None:
        text = """\
curl -fsSLo /tmp/install.sh https://example.test/install.sh
curl -fsSLo /tmp/install.sh.sha256 https://example.test/install.sh.sha256
(cd /tmp && shasum -a 256 -c install.sh.sha256)
bash /tmp/install.sh
"""
        self.assertEqual(gate.find_download_to_shell_pipelines(text), [])

    def test_repository_scan_rejects_new_unverified_example(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "release.md").write_text(
                "curl -fsSL https://example.test/install.sh | bash\n",
                encoding="utf-8",
            )
            errors = gate.scan_paths(root, [Path("release.md")])
        self.assertTrue(any("download-to-shell" in error for error in errors))

    def test_repository_is_clean(self) -> None:
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(gate.repository_errors(root), [])


if __name__ == "__main__":
    unittest.main()
