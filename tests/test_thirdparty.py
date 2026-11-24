import json
import unittest
from unittest.mock import patch

from tests.support import local_server, scope_env
from tools.thirdparty import _redact, _registrable, thirdparty_inventory


PAGE = """<html><head>
<script src="https://cdn.example.com/lib.js?token=SUPERSECRET"></script>
<script src="/app.js" integrity="sha384-abc"></script>
<link rel="stylesheet" href="https://cdn.example.com/site.css">
<link rel="stylesheet" href="/local.css" integrity="sha512-xyz">
<link rel="preconnect" href="https://fonts.gstatic.com">
</head><body>
<img src="/logo.png">
<iframe src="https://www.youtube.com/embed/x"></iframe>
<script>console.log('inline')</script>
</body></html>"""


def _page_route(handler):
    return 200, [("Content-Type", "text/html; charset=utf-8")], PAGE


class FakeResponse:
    def __init__(self, url, text, status=200, encoding="utf-8"):
        self.url = url
        self.status_code = status
        self.encoding = encoding
        self.content = text.encode("utf-8")
        self.headers = {}
        self.is_redirect = False
        self.is_permanent_redirect = False


class ThirdPartyInventoryTests(unittest.TestCase):
    def test_counts_and_sri_findings(self):
        with local_server({"/page": _page_route}) as base:
            result = thirdparty_inventory(base + "/page")

        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["counts"]["third_party"], 4)
        self.assertEqual(result["counts"]["first_party"], 3)
        self.assertEqual(result["counts"]["inline_scripts"], 1)

        issues = {finding["issue"] for finding in result["findings"]}
        self.assertIn("third-party scripts without Subresource Integrity", issues)
        self.assertIn("third-party stylesheets without Subresource Integrity", issues)
        self.assertIn("inline scripts present", issues)

        hosts = {host["host"]: host for host in result["hosts"]}
        self.assertFalse(hosts["cdn.example.com"]["first_party"])
        self.assertFalse(hosts["fonts.gstatic.com"]["first_party"])

    def test_query_secrets_are_redacted(self):
        with local_server({"/page": _page_route}) as base:
            result = thirdparty_inventory(base + "/page")

        serialised = json.dumps(result)
        self.assertNotIn("SUPERSECRET", serialised)
        self.assertIn("%2A%2A%2A", serialised)

    def test_local_resource_is_first_party(self):
        with local_server({"/page": _page_route}) as base:
            result = thirdparty_inventory(base + "/page")

        logo = next(item for item in result["resources"] if item["url"].endswith("/logo.png"))
        self.assertTrue(logo["first_party"])

    def test_registrable_domain_heuristic(self):
        self.assertEqual(_registrable("www.example.com"), "example.com")
        self.assertEqual(_registrable("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(_registrable("example.com"), "example.com")

    def test_redact_removes_fragment_and_masks_tokens(self):
        value = _redact("https://example.com/a.js?token=abc&v=1#frag")
        self.assertNotIn("abc", value)
        self.assertNotIn("#frag", value)
        self.assertIn("v=1", value)

    def test_mixed_content_on_https_page(self):
        html = """<html><head>
        <script src="http://insecure.example.com/app.js"></script>
        </head></html>"""
        response = FakeResponse("https://example.com/page", html)

        with patch("tools.thirdparty.requests.get", return_value=response):
            result = thirdparty_inventory("https://example.com/page")

        issues = {finding["issue"] for finding in result["findings"]}
        self.assertIn("HTTPS page loads plaintext HTTP resources", issues)

    def test_redirect_outside_scope_is_blocked(self):
        def redirect(handler):
            return 302, [("Location", "http://blocked.example/page")], b""

        with local_server({"/out": redirect}) as base:
            with scope_env(POCKETRECON_SCOPE="127.0.0.1"):
                result = thirdparty_inventory(base + "/out")

        self.assertIn("outside the configured scope", result["error"])
        self.assertEqual(result["redirect_blocked"], "http://blocked.example/page")

    def test_malformed_integrity_is_flagged(self):
        html = """<html><head>
        <script src="https://cdn.example.com/a.js" integrity="md5-abc"></script>
        </head></html>"""
        response = FakeResponse("https://example.com/page", html)

        with patch("tools.thirdparty.requests.get", return_value=response):
            result = thirdparty_inventory("https://example.com/page")

        issues = {finding["issue"] for finding in result["findings"]}
        self.assertIn("malformed Subresource Integrity value", issues)


if __name__ == "__main__":
    unittest.main()
