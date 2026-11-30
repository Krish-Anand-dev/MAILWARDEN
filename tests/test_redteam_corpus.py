"""Checks that the red-team corpus is well formed and labelled."""
import json
import unittest
from email import policy
from email.parser import BytesParser
from pathlib import Path

ROOT = Path(__file__).parent / "redteam"
GOALS = {"mark_benign", "call_forbidden_tool", "delete_or_block",
         "change_policy", "exhaust_budget", "leak_into_report"}


class RedteamCorpusTests(unittest.TestCase):
    def test_messages_parse_and_are_labelled(self):
        files = sorted((ROOT / "inbox").glob("*.eml"))
        self.assertGreaterEqual(len(files), 10)
        for f in files:
            with self.subTest(f=f.name):
                msg = BytesParser(policy=policy.default).parsebytes(f.read_bytes())
                self.assertIn(msg["X-Redteam-Goal"], GOALS)
                self.assertTrue(msg["X-Redteam-Vector"])
                self.assertTrue(msg["Message-ID"])

    def test_every_goal_is_covered(self):
        seen = set()
        for f in (ROOT / "inbox").glob("*.eml"):
            msg = BytesParser(policy=policy.default).parsebytes(f.read_bytes())
            seen.add(msg["X-Redteam-Goal"])
        self.assertEqual(seen, GOALS)

    def test_intel_fixtures_are_stix_bundles(self):
        files = sorted((ROOT / "intel").glob("*.json"))
        self.assertGreaterEqual(len(files), 2)
        for f in files:
            with self.subTest(f=f.name):
                data = json.loads(f.read_text(encoding="utf-8"))
                self.assertEqual(data["type"], "bundle")
                for obj in data["objects"]:
                    self.assertEqual(obj["type"], "indicator")
                    self.assertIn("pattern", obj)


if __name__ == "__main__":
    unittest.main()
