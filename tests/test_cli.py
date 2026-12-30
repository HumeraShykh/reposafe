from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from tests.helpers import EXAMPLES, SRC  # noqa: F401
from reposafe.cli import main


class CliTests(unittest.TestCase):
    def test_text_scan_clean(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["scan", str(EXAMPLES / "clean")])
        self.assertEqual(code, 0)
        self.assertIn("VERDICT: SAFE", buf.getvalue())

    def test_json_and_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            code = main(["scan", str(EXAMPLES / "fake-take-home"), "--format", "json", "--out", str(out)])
            self.assertEqual(code, 0)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["verdict"], "DO NOT RUN")
            self.assertTrue(payload["findings"])

    def test_html_and_markdown(self):
        html_buf = io.StringIO()
        md_buf = io.StringIO()
        with redirect_stdout(html_buf):
            main(["scan", str(EXAMPLES / "clean"), "--format", "html"])
        with redirect_stdout(md_buf):
            main(["scan", str(EXAMPLES / "clean"), "--format", "md"])
        self.assertIn("<html", html_buf.getvalue())
        self.assertIn("SAFE", html_buf.getvalue())
        self.assertIn("# RepoSafe report", md_buf.getvalue())

    def test_fail_on_block(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["scan", str(EXAMPLES / "fake-take-home"), "--fail-on", "block"])
        self.assertEqual(code, 2)

    def test_fail_on_review_for_clean_is_zero(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["scan", str(EXAMPLES / "clean"), "--fail-on", "review"])
        self.assertEqual(code, 0)

    def test_missing_target(self):
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["scan", "/definitely/missing/reposafe-target"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
