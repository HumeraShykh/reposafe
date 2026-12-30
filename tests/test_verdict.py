from __future__ import annotations

import unittest

from tests.helpers import SRC  # noqa: F401
from reposafe.catalog import RULES
from reposafe.models import Finding
from reposafe.verdict import compute_verdict


def finding(rule_id: str) -> Finding:
    return Finding(rule_id=rule_id, path="x", line=1, snippet="x")


class VerdictTests(unittest.TestCase):
    def test_critical_is_do_not_run(self):
        self.assertEqual(compute_verdict([finding("RS006")], RULES), "DO NOT RUN")

    def test_high_is_review(self):
        self.assertEqual(compute_verdict([finding("RS001")], RULES), "REVIEW")

    def test_three_mediums_are_review(self):
        findings = [finding("RS009"), finding("RS012"), finding("RS019")]
        self.assertEqual(compute_verdict(findings, RULES), "REVIEW")

    def test_two_mediums_are_safe(self):
        findings = [finding("RS009"), finding("RS012")]
        self.assertEqual(compute_verdict(findings, RULES), "SAFE")

    def test_empty_is_safe(self):
        self.assertEqual(compute_verdict([], RULES), "SAFE")


if __name__ == "__main__":
    unittest.main()
