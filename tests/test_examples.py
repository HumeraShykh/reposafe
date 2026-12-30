from __future__ import annotations

import unittest

from tests.helpers import EXAMPLES
from reposafe.scanner import scan_path


class ExampleScanTests(unittest.TestCase):
    def test_clean_example_is_safe(self):
        result = scan_path(EXAMPLES / "clean")
        self.assertEqual(result.verdict, "SAFE")
        blocking = [
            item
            for item in result.findings
            if result.rules[item.rule_id].severity in {"medium", "high", "critical"}
        ]
        self.assertEqual(blocking, [])

    def test_fake_take_home_is_do_not_run(self):
        result = scan_path(EXAMPLES / "fake-take-home")
        self.assertEqual(result.verdict, "DO NOT RUN")
        rule_ids = {item.rule_id for item in result.findings}
        for expected in ("RS001", "RS003", "RS006", "RS013", "RS017", "RS018", "RS021"):
            self.assertIn(expected, rule_ids)

    def test_malicious_skill_needs_skills_flag_for_skill_rules(self):
        without = scan_path(EXAMPLES / "malicious-skill", skills=False)
        with_skills = scan_path(EXAMPLES / "malicious-skill", skills=True)
        self.assertFalse(any(item.rule_id in {"RS026", "RS027", "RS028"} for item in without.findings))
        skill_ids = {item.rule_id for item in with_skills.findings}
        self.assertIn("RS026", skill_ids)
        self.assertIn("RS027", skill_ids)
        self.assertIn("RS028", skill_ids)
        self.assertEqual(with_skills.verdict, "DO NOT RUN")


if __name__ == "__main__":
    unittest.main()
