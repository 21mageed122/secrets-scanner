import subprocess
import tempfile
import unittest
from pathlib import Path
from scan import audit


class HistoryTest(unittest.TestCase):
    def test_removed_synthetic_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            def git(*args):
                subprocess.run(["git", "-C", root, "-c", "user.name=Demo", "-c",
                                "user.email=demo@example.invalid", *args], check=True, capture_output=True)
            git("init")
            config = root / "config.env"
            token = "ghp_" + "A" * 36
            config.write_text("TOKEN=" + token)
            git("add", ".")
            git("commit", "-m", "Synthetic fixture")
            config.write_text("TOKEN=")
            git("add", ".")
            git("commit", "-m", "Remove fixture")
            self.assertEqual(audit(root, False)["findings"], [])
            result = audit(root, True)
            self.assertEqual(result["revisions"], 2)
            self.assertEqual(len(result["findings"]), 1)
            self.assertEqual(result["findings"][0]["line"], 1)
            self.assertNotIn(token, str(result))
