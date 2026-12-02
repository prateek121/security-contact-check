"""Black-box regression tests for the security contact checker."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CLI = Path(__file__).with_name("check_contact.py").resolve()
CONTACT = "Contact: mailto:security@example.org"
EXPIRES = "Expires: 2030-07-01T12:00:00Z"


class ContactCheckTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "security.txt"

    def check(self, *lines, options=()):
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return self.invoke(*options)

    def invoke(self, *options):
        return subprocess.run(
            [sys.executable, str(CLI), str(self.path), "--as-of", "2030-07-01", *options],
            capture_output=True,
            text=True,
            timeout=10,
        )

    def assert_status(self, result, expected):
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_valid_plaintext_and_json(self):
        for options in ((), ("--json",)):
            with self.subTest(options=options):
                result = self.check(CONTACT, EXPIRES, options=options)
                self.assert_status(result, 0)
                if options:
                    json.loads(result.stdout)

    def test_comments_extensions_multiple_contacts(self):
        result = self.check("# Security team", "", CONTACT,
                            "Contact: https://example.org/report",
                            "X-Department: Trust", EXPIRES)
        self.assert_status(result, 0)

    def test_expiry_required_and_unique(self):
        for fields in ((), (EXPIRES, EXPIRES)):
            with self.subTest(fields=fields):
                self.assert_status(self.check(CONTACT, *fields), 1)

    def test_invalid_expiry(self):
        for value in ("never", "2030-09-31T00:00:00Z", "2030-07-02T00:00:00"):
            with self.subTest(value=value):
                self.assert_status(self.check(CONTACT, "Expires: " + value), 1)

    def test_expiry_boundary_with_offsets(self):
        for timestamp, expected in (
            ("2030-07-01T00:00:00Z", 1),
            ("2030-07-01T01:00:00+01:00", 1),
            ("2030-06-30T23:59:59Z", 1),
            ("2030-07-01T00:00:00.0000001Z", 0),
            ("2030-07-01T00:00:01Z", 0),
        ):
            with self.subTest(timestamp=timestamp):
                self.assert_status(self.check(CONTACT, "Expires: " + timestamp), expected)

    def test_missing_or_relative_contact(self):
        for fields in ((), ("Contact: ",), ("Contact: /report",)):
            with self.subTest(fields=fields):
                self.assert_status(self.check(*fields, EXPIRES), 1)

    def test_insecure_web_contact(self):
        self.assert_status(self.check("Contact: http://example.org/report", EXPIRES), 1)

    def test_malformed_line(self):
        self.assert_status(self.check(CONTACT, EXPIRES, "Missing field separator"), 1)

    def test_json_findings(self):
        result = self.check(EXPIRES, options=("--json",))
        self.assert_status(result, 1)
        json.loads(result.stdout)

    def test_missing_file(self):
        self.assert_status(self.invoke(), 2)


if __name__ == "__main__":
    unittest.main()
