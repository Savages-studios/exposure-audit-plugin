#!/usr/bin/env python3
"""Regression tests for scripts/exposure_audit.py — stdlib only, no network.

Each test pins one of the verdict-accuracy defects fixed in this change:
  FATAL  SPF grading accepted anything (`v=spf1 +all` reported "strict").
  SERIOUS CT subdomain filter admitted strangers' domains (notexample.com).
  SERIOUS Exposed-file verdicts were status-only (catch-all false HIGHs).
  SERIOUS Lookup failure was indistinguishable from absence (fabricated
          findings for a domain the scanner could not see).
"""
import importlib.util
import json
import pathlib
import unittest
from unittest import mock

ENGINE = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "exposure_audit.py"
spec = importlib.util.spec_from_file_location("exposure_audit", ENGINE)
ea = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ea)

ALL_HEADERS = {h: "x" for h in ea.SECURITY_HEADERS}
TLS_OK = {"version": "TLSv1.3", "issuer": "Test CA", "verified": True}


def dns_map(spf="v=spf1 -all", dmarc="v=DMARC1; p=reject"):
    return {
        ("_dmarc.example.com", "TXT"): [dmarc] if dmarc else [],
        ("example.com", "TXT"): [spf] if spf else [],
        ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
        ("example.com", "MX"): ["mx.example.com"],
    }


def run_audit(dns=None, http=None, tls=TLS_OK, ct=()):
    """Run audit_domain with every network seam mocked."""
    dns = dns_map() if dns is None else dns
    if http is None:
        http = lambda url, timeout=15: (200, dict(ALL_HEADERS), b"<html>site</html>")
    with mock.patch.object(ea, "dns_query", lambda n, t: dns.get((n, t), [])), \
         mock.patch.object(ea, "http_get", http), \
         mock.patch.object(ea, "tls_info", lambda host: tls), \
         mock.patch.object(ea, "ct_subdomains", lambda domain: list(ct)):
        return ea.audit_domain("example.com")


def titles(result, needle):
    return [f for f in result["findings"] if needle in f["title"]]


class TestSpfGrading(unittest.TestCase):
    def test_plus_all_is_permissive(self):
        self.assertEqual(ea.classify_spf("v=spf1 +all")["verdict"], "permissive")

    def test_bare_all_defaults_to_plus(self):
        self.assertEqual(ea.classify_spf("v=spf1 all")["verdict"], "permissive")

    def test_question_all_is_neutral(self):
        self.assertEqual(ea.classify_spf("v=spf1 ?all")["verdict"], "neutral")

    def test_tilde_all_is_softfail(self):
        self.assertEqual(ea.classify_spf("v=spf1 ~all")["verdict"], "softfail")

    def test_minus_all_is_strict(self):
        self.assertEqual(ea.classify_spf("v=spf1 ip4:192.0.2.1 -all")["verdict"], "strict")

    def test_redirect_without_all_delegates(self):
        g = ea.classify_spf("v=spf1 redirect=_spf.example.net")
        self.assertEqual(g["verdict"], "redirect")
        self.assertEqual(g["redirect"], "_spf.example.net")

    def test_mechanisms_without_terminal(self):
        self.assertEqual(ea.classify_spf("v=spf1 include:_spf.example.net")["verdict"],
                         "no-terminal")

    def test_empty_record_has_no_terminal(self):
        self.assertEqual(ea.classify_spf("v=spf1")["verdict"], "no-terminal")

    def test_terminal_wins_over_redirect(self):
        g = ea.classify_spf("v=spf1 redirect=_spf.example.net -all")
        self.assertEqual(g["verdict"], "strict")

    def test_audit_plus_all_is_high_finding_not_positive(self):
        r = run_audit(dns=dns_map(spf="v=spf1 +all"))
        hits = titles(r, "SPF")
        self.assertEqual([(f["severity"], f["title"]) for f in hits],
                         [("HIGH", "SPF is permissive (`+all`)")])
        self.assertFalse(any("SPF" in p for p in r["positives"]))

    def test_audit_minus_all_is_strict_positive(self):
        r = run_audit(dns=dns_map(spf="v=spf1 -all"))
        self.assertEqual(titles(r, "SPF"), [])
        self.assertTrue(any("SPF present and strict" in p for p in r["positives"]))

    def test_audit_missing_spf_still_high(self):
        r = run_audit(dns=dns_map(spf=""))
        self.assertEqual([f["severity"] for f in titles(r, "No SPF")], ["HIGH"])


class TestCtFilter(unittest.TestCase):
    def _ct(self, names):
        rows = [{"name_value": n} for n in names]

        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return json.dumps(rows).encode()

        with mock.patch.object(ea.urllib.request, "urlopen", lambda req, timeout=30: Resp()):
            return ea.ct_subdomains("example.com")

    def test_strangers_domains_excluded(self):
        got = self._ct(["notexample.com", "evil-example.com", "example.com.evil.net"])
        self.assertEqual(got, [])

    def test_true_subdomains_kept(self):
        got = self._ct(["sub.example.com", "deep.sub.example.com", "example.com",
                        "*.example.com", "EXAMPLE.com"])
        self.assertEqual(got, ["deep.sub.example.com", "example.com", "sub.example.com"])

    def test_ct_failure_raises_lookup_failed(self):
        def boom(req, timeout=30): raise OSError("crt.sh unreachable")
        with mock.patch.object(ea.urllib.request, "urlopen", boom):
            with self.assertRaises(ea.LookupFailed):
                ea.ct_subdomains("example.com")


class TestDnsFailureContract(unittest.TestCase):
    def test_network_error_raises_not_empty(self):
        def boom(req, timeout=15): raise OSError("resolver unreachable")
        with mock.patch.object(ea.urllib.request, "urlopen", boom):
            with self.assertRaises(ea.LookupFailed):
                ea.dns_query("example.com", "TXT")

    def test_servfail_status_raises(self):
        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return json.dumps({"Status": 2}).encode()
        with mock.patch.object(ea.urllib.request, "urlopen", lambda req, timeout=15: Resp()):
            with self.assertRaises(ea.LookupFailed):
                ea.dns_query("example.com", "TXT")

    def test_nxdomain_is_an_answer_not_a_failure(self):
        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return json.dumps({"Status": 3}).encode()
        with mock.patch.object(ea.urllib.request, "urlopen", lambda req, timeout=15: Resp()):
            self.assertEqual(ea.dns_query("example.com", "TXT"), [])


class TestFailureIsNotAbsence(unittest.TestCase):
    def test_all_network_dead_yields_no_findings(self):
        def dead_dns(name, rtype): raise ea.LookupFailed("simulated resolver failure")
        def dead_ct(domain): raise ea.LookupFailed("ct down")
        with mock.patch.object(ea, "dns_query", dead_dns), \
             mock.patch.object(ea, "http_get",
                               lambda url, timeout=15: (None, {"error": "unreachable"}, b"")), \
             mock.patch.object(ea, "tls_info",
                               lambda host: {"verified": False, "error": "unreachable"}), \
             mock.patch.object(ea, "ct_subdomains", dead_ct):
            r = ea.audit_domain("example.com")
        self.assertEqual(r["findings"], [])
        self.assertTrue(r["unverified"])
        self.assertIn("Could not verify", r["markdown"])
        checks = {u["check"] for u in r["unverified"]}
        self.assertIn("DMARC record", checks)
        self.assertIn("SPF record", checks)
        self.assertIn("CAA record", checks)

    def test_partial_dns_failure_only_marks_dns_checks(self):
        def flaky_dns(name, rtype): raise ea.LookupFailed("resolver down")
        with mock.patch.object(ea, "dns_query", flaky_dns), \
             mock.patch.object(ea, "http_get",
                               lambda url, timeout=15: (200, dict(ALL_HEADERS), b"ok")), \
             mock.patch.object(ea, "tls_info", lambda host: TLS_OK), \
             mock.patch.object(ea, "ct_subdomains", lambda domain: []):
            r = ea.audit_domain("example.com")
        self.assertEqual(titles(r, "DMARC"), [])
        self.assertEqual(titles(r, "SPF"), [])
        self.assertEqual(titles(r, "CAA"), [])
        self.assertTrue(any("TLS is modern" in p for p in r["positives"]))

    def test_cert_error_is_still_a_tls_finding(self):
        r = run_audit(tls={"verified": False,
                           "error": "certificate verify failed: certificate has expired"})
        self.assertEqual([f["severity"] for f in titles(r, "TLS problem")], ["HIGH"])
        self.assertFalse(any(u["check"] == "TLS handshake" for u in r["unverified"]))


class TestExposedFiles(unittest.TestCase):
    def test_catchall_spa_yields_no_exposure_findings(self):
        shell = b"<html><body>SPA shell</body></html>"
        r = run_audit(http=lambda url, timeout=15: (200, dict(ALL_HEADERS), shell))
        self.assertEqual(titles(r, "Exposed file"), [])

    def test_genuine_exposure_still_found(self):
        def http(url, timeout=15):
            if url.endswith("/.git/HEAD"):
                return 200, dict(ALL_HEADERS), b"ref: refs/heads/main\n"
            if url.endswith("/.env"):
                return 200, dict(ALL_HEADERS), b"DB_PASSWORD=hunter2\nAPI_KEY=abc\n"
            return 404, dict(ALL_HEADERS), b"not found"
        r = run_audit(http=http)
        self.assertEqual(sorted(f["title"] for f in titles(r, "Exposed file")),
                         ["Exposed file: /.env", "Exposed file: /.git/HEAD"])

    def test_200_html_body_is_not_an_exposure(self):
        def http(url, timeout=15):
            if url.rstrip("/").endswith("example.com"):
                return 200, dict(ALL_HEADERS), b"<html>home</html>"
            return 200, dict(ALL_HEADERS), b"<html>soft 404 page</html>"
        r = run_audit(http=http)
        self.assertEqual(titles(r, "Exposed file"), [])

    def test_git_head_sha_signature(self):
        self.assertTrue(ea._git_head_exposed(b"ref: refs/heads/main\n"))
        self.assertTrue(ea._git_head_exposed(b"a" * 40 + b"\n"))
        self.assertFalse(ea._git_head_exposed(b"<html>shell</html>"))
        self.assertFalse(ea._git_head_exposed(b""))

    def test_env_signature(self):
        self.assertTrue(ea._env_exposed(b"SECRET_KEY=x\nDEBUG=1\n"))
        self.assertFalse(ea._env_exposed(b"<html>shell</html>"))
        self.assertFalse(ea._env_exposed(b"just some text\n"))


if __name__ == "__main__":
    unittest.main()
