import unittest
from unittest.mock import patch

from tests.support import local_server
from tools.cors import cors_test


def _reflect_route(handler):
    origin = handler.headers.get("Origin")
    headers = [("Content-Type", "text/plain")]

    if origin:
        headers.append(("Access-Control-Allow-Origin", origin))
        headers.append(("Access-Control-Allow-Credentials", "true"))

    headers.append(("Access-Control-Allow-Methods", "GET, POST"))
    return 200, headers, b"ok"


def _wildcard_route(handler):
    return 200, [
        ("Content-Type", "text/plain"),
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Credentials", "true"),
    ], b"ok"


def _plain_route(handler):
    return 200, [("Content-Type", "text/plain")], b"ok"


class CorsTests(unittest.TestCase):
    def test_reflected_origin_with_credentials_is_high(self):
        with local_server({"/reflect": _reflect_route}) as base:
            result = cors_test(base + "/reflect")

        self.assertTrue(result["cors_enabled"])
        issues = {finding["issue"]: finding["severity"] for finding in result["findings"]}

        self.assertEqual(
            issues["arbitrary origin is reflected with credentials"], "high"
        )
        self.assertEqual(issues["null origin is allowed"], "high")
        self.assertEqual(
            issues["dynamic CORS response without Vary: Origin"], "medium"
        )

    def test_wildcard_with_credentials_is_high(self):
        with local_server({"/wildcard": _wildcard_route}) as base:
            result = cors_test(base + "/wildcard")

        issues = {finding["issue"] for finding in result["findings"]}
        self.assertIn("wildcard origin combined with credentials", issues)

    def test_missing_cors_headers_is_informational(self):
        with local_server({"/plain": _plain_route}) as base:
            result = cors_test(base + "/plain")

        self.assertFalse(result["cors_enabled"])
        self.assertEqual(result["summary"]["high"], 0)
        issues = {finding["issue"] for finding in result["findings"]}
        self.assertIn("no CORS headers observed", issues)

    def test_untrusted_subdomain_is_reported(self):
        def fake_probe(url, method="GET", origin=None, extra_headers=None, timeout=10):
            acao = None

            if origin == "https://probe.example.com":
                acao = origin

            return {
                "method": method,
                "request_origin": origin,
                "status_code": 200,
                "acao": acao,
                "acac": None,
                "acam": None,
                "acah": None,
                "aceh": None,
                "vary": None,
            }

        with patch("tools.cors._probe", side_effect=fake_probe):
            result = cors_test("https://example.com")

        issues = {finding["issue"] for finding in result["findings"]}
        self.assertIn("any subdomain of the target is trusted", issues)
        self.assertIn("subdomain_origin", {probe["name"] for probe in result["probes"]})

    def test_rejects_non_http_url(self):
        result = cors_test("ftp://example.com")
        self.assertIn("error", result)


if __name__ == "__main__":
    unittest.main()
