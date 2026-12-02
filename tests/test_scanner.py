"""Tests for bundle-secrets.

No network calls to real third-party sites: the end-to-end test serves
a local HTML+JS fixture with python's own http.server in-process.
"""

import functools
import http.server
import json
import os
import socketserver
import subprocess
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bundle_secrets.patterns import PATTERNS  # noqa: E402
from bundle_secrets.scanner import (  # noqa: E402
    ScanError,
    discover_scripts,
    extract_findings,
    redact,
    scan_url,
)

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


class LocalServer:
    """Threaded http.server rooted at tests/fixtures, on a free port."""

    def __enter__(self):
        handler = functools.partial(
            http.server.SimpleHTTPRequestHandler, directory=FIXTURES
        )
        self.httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return f"http://127.0.0.1:{self.port}/index.html"

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


class TestPatterns(unittest.TestCase):
    def test_pattern_library_has_at_least_ten_types(self):
        types = {p[0] for p in PATTERNS}
        self.assertGreaterEqual(len(types), 10, f"only {len(types)} types: {sorted(types)}")

    def test_aws_key_detected(self):
        findings = extract_findings("b.js", 'const key = "AKIA' 'IOSFODNN7EXAMPLE";')
        self.assertEqual([f.type for f in findings], ["aws-access-key-id"])

    def test_stripe_and_github_and_slack_detected(self):
        js = (
            'const stripeKey = "sk_live_' '4eC39HqLyjWDarjtT1zdp7dc";\n'
            'const gh = "ghp_' 'abcdefghij1234567890abcdefghij1234";\n'
            'const slack = "xoxb-12345' '6789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv";\n'
        )
        types = {f.type for f in extract_findings("b.js", js)}
        self.assertIn("stripe-secret-key", types)
        self.assertIn("github-token", types)
        self.assertIn("slack-token", types)

    def test_gcp_key_and_jwt_detected(self):
        js = (
            'const gcp = "AIza' 'SyA-1234567890abcdefghijklmnopqrstu";\n'
            'const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
            'eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c";\n'
        )
        types = {f.type for f in extract_findings("b.js", js)}
        self.assertIn("gcp-api-key", types)
        self.assertIn("jwt", types)

    def test_decoy_random_string_not_flagged(self):
        js = 'const welcomeMessage = "Xk9fQ2hLmN4pR7sT1vW8yZ3aB6dE0gH5jK";\nconsole.log(welcomeMessage);\n'
        self.assertEqual(extract_findings("b.js", js), [])

    def test_low_entropy_placeholder_not_flagged(self):
        js = 'const apiSecret = "your-secret-here";\n'
        self.assertEqual(extract_findings("b.js", js), [])

    def test_redaction_hides_most_of_secret(self):
        secret = "AKIA' 'IOSFODNN7EXAMPLE"
        redacted = redact(secret)
        self.assertTrue(redacted.startswith("AKIA"))
        self.assertNotIn(secret[4:], redacted)
        self.assertEqual(len(redacted), len(secret))


class TestUsageVerification(unittest.TestCase):
    def test_cloudinary_secret_used_in_signing_is_confirmed(self):
        with open(os.path.join(FIXTURES, "app.js")) as fh:
            js = fh.read()
        findings = extract_findings("app.js", js)
        cloudinary = [f for f in findings if f.type == "cloudinary-api-secret"]
        self.assertEqual(len(cloudinary), 1)
        self.assertEqual(cloudinary[0].confidence, "CONFIRMED-IN-USE")
        self.assertIn("api_sign_request", cloudinary[0].evidence)
        # The decoy must not appear, and the secret must not be double-reported.
        self.assertEqual(len(findings), 1)
        self.assertNotIn("Xk9f", cloudinary[0].redacted)

    def test_unused_secret_is_candidate(self):
        js = 'const apiSecret = "aB3dEfGhIjKlMnOpQrStUvWxYz1234567890AbCdEf";\n'
        findings = extract_findings("b.js", js)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].confidence, "CANDIDATE")

    def test_bearer_token_in_auth_header_is_confirmed(self):
        js = 'fetch(url, { headers: { Authorization: "Bearer abcdefghij1234567890ABCDEF" } });\n'
        findings = [f for f in extract_findings("b.js", js) if f.type == "generic-bearer-token"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].confidence, "CONFIRMED-IN-USE")


class TestDiscovery(unittest.TestCase):
    def test_relative_and_absolute_script_src_resolved(self):
        html = '<script src="/app.js"></script><script src="lib/util.js"></script><script src="/app.js"></script>'
        self.assertEqual(
            discover_scripts(html, "http://127.0.0.1:8000/page/index.html"),
            ["http://127.0.0.1:8000/app.js", "http://127.0.0.1:8000/page/lib/util.js"],
        )

    def test_non_js_scripts_ignored(self):
        html = '<script src="/data.json"></script><script>var x = 1;</script>'
        self.assertEqual(discover_scripts(html, "http://example.invalid/"), [])


class TestEndToEndLocalServer(unittest.TestCase):
    def test_fixture_scan_flags_confirmed_cloudinary_secret(self):
        with LocalServer() as url:
            result = scan_url(url, timeout=5)
        self.assertEqual(len(result.bundles), 1)
        self.assertTrue(result.bundles[0].endswith("/app.js"))
        self.assertEqual(len(result.findings), 1)
        finding = result.findings[0]
        self.assertEqual(finding.type, "cloudinary-api-secret")
        self.assertEqual(finding.confidence, "CONFIRMED-IN-USE")
        self.assertEqual(finding.severity, "High")

    def test_clean_page_has_no_findings(self):
        with LocalServer() as url:
            result = scan_url(url.replace("index.html", "clean.html"), timeout=5)
        self.assertEqual(result.findings, [])

    def test_unreachable_target_raises_scan_error(self):
        with self.assertRaises(ScanError):
            scan_url("http://127.0.0.1:1/nope", timeout=2)


class TestCli(unittest.TestCase):
    def test_cli_exit_code_1_with_findings_and_json(self):
        with LocalServer() as url:
            proc = subprocess.run(
                [sys.executable, "-m", "bundle_secrets", url, "--json", "--timeout", "5"],
                cwd=os.path.join(os.path.dirname(__file__), ".."),
                capture_output=True, text=True, timeout=30,
            )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["findings"][0]["confidence"], "CONFIRMED-IN-USE")
        # Full secret must never appear in JSON output.
        self.assertNotIn("aB3dEfGhIjKlMnOpQrStUvWxYz1234567890AbCdEf", proc.stdout)

    def test_cli_exit_code_2_on_error(self):
        proc = subprocess.run(
            [sys.executable, "-m", "bundle_secrets", "http://127.0.0.1:1/nope", "--timeout", "2"],
            cwd=os.path.join(os.path.dirname(__file__), ".."),
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
