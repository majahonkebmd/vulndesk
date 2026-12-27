"""Offline environment upgrade tests (stdlib only)."""
from pathlib import Path
import tempfile
import unittest

from scripts.setup_env import SECRET_KEYS,extend_env


class EnvironmentUpgradeTests(unittest.TestCase):
    def test_new_env_distinct_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/".env"
            self.assertTrue(extend_env(path))
            original=path.read_text()
            values=dict(line.split("=",1) for line in original.splitlines())
            self.assertEqual(len({values[k] for k in SECRET_KEYS}),len(SECRET_KEYS))
            self.assertFalse(extend_env(path))
            self.assertEqual(path.read_text(),original)

    def test_existing_credentials_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/".env"
            original="VULNDESK_DB_PASSWORD=existing_dev\nVULNDESK_TEST_DB_PASSWORD=existing_test\nAPP_PORT=9000"
            path.write_text(original)
            self.assertTrue(extend_env(path))
            self.assertTrue(path.read_text().startswith(original+"\n"))

    def test_blank_key_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/".env"
            path.write_text("VULNDESK_DB_PASSWORD=\n")
            with self.assertRaises(ValueError):
                extend_env(path)
            self.assertEqual(path.read_text(),"VULNDESK_DB_PASSWORD=\n")
