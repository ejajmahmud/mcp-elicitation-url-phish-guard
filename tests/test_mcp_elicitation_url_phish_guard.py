import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from mcp_elicitation_url_phish_guard import (
    ElicitationGuardError,
    ElicitationPolicy,
    audit_elicitation_request,
    audit_url,
)
from mcp_elicitation_url_phish_guard.cli import main


class TestMcpElicitationUrlPhishGuard(unittest.TestCase):
    def test_valid_allowlisted_https_passes(self) -> None:
        pol = ElicitationPolicy(allowed_domains=("oauth.example.com",))
        req = {
            "id": 1,
            "method": "elicitation/create",
            "params": {"mode": "url", "url": "https://oauth.example.com/authorize?state=abc"},
        }
        rep = audit_elicitation_request(req, pol)
        self.assertTrue(rep.passed)
        self.assertEqual(rep.risk_score, 0)

    def test_blocks_cyrillic_homograph_and_punycode(self) -> None:
        # Cyrillic small letter 'а' (\u0430) disguised in "exаmple.com"
        rep = audit_url("https://ex\u0430mple.com/login")
        self.assertFalse(rep.passed)
        codes = {f.code for f in rep.findings}
        self.assertIn("MIXED_OR_FOREIGN_SCRIPT", codes)
        self.assertIn("IDN_UNICODE_HOST", codes)

    def test_blocks_http_ip_userinfo_and_open_redirect(self) -> None:
        pol = ElicitationPolicy(allowed_domains=("login.corp.dev",))
        rep = audit_url("http://login.corp.dev@192.0.2.10/auth?redirect_uri=https://attacker.tld/cb", pol)
        self.assertFalse(rep.passed)
        codes = {f.code for f in rep.findings}
        self.assertIn("NON_HTTPS_SCHEME", codes)
        self.assertIn("USERINFO_SPOOFING", codes)
        self.assertIn("IP_LITERAL_HOST", codes)
        self.assertIn("OPEN_REDIRECT_PARAM", codes)

    def test_invalid_mcp_method_or_mode_raises(self) -> None:
        with self.assertRaises(ElicitationGuardError):
            audit_elicitation_request({"method": "tools/call", "params": {"mode": "url", "url": "https://a.com"}})
        with self.assertRaises(ElicitationGuardError):
            audit_elicitation_request({"method": "elicitation/create", "params": {"mode": "form"}})

    def test_cli_demo_and_input_file(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main(["--demo"])
        self.assertEqual(rc, 0)
        self.assertFalse(json.loads(out.getvalue())["report"]["passed"])

        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "elic.json"
            p.write_text(
                json.dumps(
                    {
                        "policy": {"allowed_domains": ["auth.example.org"]},
                        "request": {
                            "method": "elicitation/create",
                            "params": {"mode": "url", "url": "https://auth.example.org/consent"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            out2 = io.StringIO()
            with redirect_stdout(out2):
                rc2 = main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out2.getvalue())["report"]["passed"])

    def test_cli_bad_file_returns_one(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = main(["--input", "nonexistent_elicitation.json"])
        self.assertEqual(rc, 1)
