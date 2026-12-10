import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from _common import repo_files


class RepoFiles(unittest.TestCase):
    def test_unstaged_new_files_are_listed_and_ignored_ones_are_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.enterContext(patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, clear=True))
            root = Path(tmp)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / ".gitignore").write_text("target/\n")
            (root / "staged.rs").write_text("")
            (root / "new.rs").write_text("")
            (root / "target").mkdir()
            (root / "target" / "built.rs").write_text("")
            subprocess.run(["git", "-C", str(root), "add", "staged.rs"], check=True)
            self.assertEqual(sorted(repo_files(root, "*.rs")), [Path("new.rs"), Path("staged.rs")])


if __name__ == "__main__":
    unittest.main()
