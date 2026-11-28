import io
import json
import shutil
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import requests

from tests.support import local_server, scope_env
from tools.curl import curl_request
from tools.dns_enum import dns_lookup
from tools.header_security_audit import header_security_audit
from tools.http_client import HttpClient
from tools.ping import ping_target
from tools.web_search import web_search


def _echo_route(handler):
    length = int(handler.headers.get("Content-Length") or 0)
    body = handler.rfile.read(length).decode("utf-8") if length else ""
    payload = json.dumps({
        "method": handler.command,
        "body": body,
        "cookie": handler.headers.get("Cookie"),
    })
    return 200, [("Content-Type", "application/json")], payload


class CurlRegressionTests(unittest.TestCase):
    @unittest.skipIf(shutil.which("curl") is None, "curl binary is not installed")
    def test_json_body_survives_when_cookies_are_set(self):
        with local_server({"/echo": _echo_route}) as base:
            result = curl_request(
                base + "/echo",
                method="POST",
                data={"answer": 42},
                json_body=True,
                cookies={"sid": "abc"},
            )

        self.assertTrue(result["success"], result.get("stderr"))
        self.assertEqual(result["status_code"], 200)

        received = json.loads(result["body"])
        self.assertEqual(received["method"], "POST")
        self.assertEqual(json.loads(received["body"]), {"answer": 42})
        self.assertEqual(received["cookie"], "sid=abc")


class PingRegressionTests(unittest.TestCase):
    def test_output_is_preserved_on_failure(self):
        completed = SimpleNamespace(
            returncode=1,
            stdout="PING: transmit failed. General failure.\n",
            stderr="",
        )

        with patch("tools.ping.subprocess.run", return_value=completed) as run:
            result = ping_target("127.0.0.1", count=999)

        self.assertEqual(result["output"], "PING: transmit failed. General failure.")
        self.assertEqual(result["return_code"], 1)
        self.assertEqual(run.call_args.args[0][2], "10")


class HttpClientRegressionTests(unittest.TestCase):
    def test_private_and_metadata_addresses_are_blocked(self):
        client = HttpClient()

        for url in (
            "http://127.0.0.1/",
            "http://localhost/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    client._validate_url(url)

    def test_public_address_is_allowed(self):
        self.assertTrue(HttpClient()._validate_url("http://8.8.8.8/"))

    def test_private_networks_can_be_enabled_for_tests(self):
        self.assertTrue(
            HttpClient(allow_private_networks=True)._validate_url("http://127.0.0.1:9/")
        )

    def test_zero_redirects_does_not_crash(self):
        with local_server({"/ok": lambda h: (200, [], b"ok")}) as base:
            result = HttpClient(allow_private_networks=True).request(
                "GET", base + "/ok", follow_redirects=True, max_redirects=0
            )

        self.assertNotIn("error", result)
        self.assertEqual(result["response"]["status_code"], 200)
        self.assertFalse(result["redirect_limit_reached"])

    def test_redirect_limit_is_reported(self):
        with local_server({"/loop": lambda h: (302, [("Location", "/loop")], b"")}) as base:
            result = HttpClient(allow_private_networks=True).request(
                "GET", base + "/loop", follow_redirects=True, max_redirects=2
            )

        self.assertTrue(result["redirect_limit_reached"])
        self.assertEqual(len(result["redirect_chain"]), 3)

    def test_cross_origin_redirect_drops_authorization(self):
        captured = {}

        def check(handler):
            captured["authorization"] = handler.headers.get("Authorization")
            return 200, [], b"ok"

        with local_server({"/check": check}) as other:
            def go(handler):
                return 302, [("Location", other + "/check")], b""

            with local_server({"/go": go}) as base:
                result = HttpClient(allow_private_networks=True).request(
                    "GET", base + "/go", headers={"Authorization": "Bearer secret"}
                )

        self.assertNotIn("error", result)
        self.assertIsNone(captured["authorization"])

    def test_initial_target_outside_scope_is_rejected(self):
        with scope_env(POCKETRECON_SCOPE="example.com"):
            result = HttpClient(allow_private_networks=True).request(
                "GET", "http://127.0.0.1:9/"
            )

        self.assertIn("not covered", result["error"])

    def test_redirect_outside_scope_is_rejected(self):
        def redirect(handler):
            return 302, [("Location", "http://blocked.example/")], b""

        with local_server({"/out": redirect}) as base:
            with scope_env(POCKETRECON_SCOPE="127.0.0.1"):
                result = HttpClient(allow_private_networks=True).request(
                    "GET", base + "/out"
                )

        self.assertIn("redirect blocked by scope", result["error"])


class FakeWebResponse:
    def __init__(self, text, encoding="utf-8", apparent="utf-8"):
        self.content = text.encode("utf-8")
        self.encoding = encoding
        self.apparent_encoding = apparent
        self.headers = {"Content-Type": "text/html"}
        self.status_code = 200

    def raise_for_status(self):
        return None


class WebSearchRegressionTests(unittest.TestCase):
    HTML = (
        '<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fpage">'
        'Example &amp; Co</a>'
        '<a class="result__snippet">A <b>snippet</b> here</a>'
    )

    def test_no_debug_output_and_links_are_unwrapped(self):
        stdout = io.StringIO()

        with patch("tools.web_search.requests.get", return_value=FakeWebResponse(self.HTML)):
            with redirect_stdout(stdout):
                result = web_search("example")

        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(result["results"][0]["url"], "https://example.com/page")
        self.assertEqual(result["results"][0]["title"], "Example & Co")
        self.assertEqual(result["results"][0]["snippet"], "A snippet here")

    def test_utf8_is_used_when_requests_guesses_latin1(self):
        stdout = io.StringIO()

        with patch(
            "tools.web_search.requests.get",
            return_value=FakeWebResponse(self.HTML, encoding="ISO-8859-1", apparent="utf-8"),
        ):
            with redirect_stdout(stdout):
                result = web_search("example")

        self.assertIn("Example", result["results"][0]["title"])


class DnsEnumTests(unittest.TestCase):
    def test_txt_and_null_mx_are_reported(self):
        def fake_lookup(domain, rtype):
            if rtype == "MX":
                return [SimpleNamespace(exchange=".")], None
            if rtype == "TXT":
                return [SimpleNamespace(strings=(b"v=spf1 -all",))], None
            if rtype == "CNAME":
                return [SimpleNamespace(target="edge.example.net.")], None
            if rtype == "CAA":
                return [], None
            if rtype == "SOA":
                return [], None
            return [], None

        with patch("tools.dns_enum._lookup", side_effect=fake_lookup):
            result = dns_lookup("example.com")

        self.assertEqual(result["mx"], ["."])
        self.assertEqual(result["cname"], ["edge.example.net"])
        self.assertEqual(result["txt"], ["v=spf1 -all"])
        self.assertEqual(result["errors"], {})

    def test_resolver_errors_are_recorded(self):
        def fake_lookup(domain, rtype):
            if rtype == "A":
                return [], "timeout"
            return [], None

        with patch("tools.dns_enum._lookup", side_effect=fake_lookup):
            result = dns_lookup("example.com")

        self.assertEqual(result["errors"]["a"], "timeout")


class FakeAuditResponse:
    def __init__(self, url, headers=None, history=None, status_code=200):
        self.url = url
        self.headers = headers or {}
        self.history = history or []
        self.status_code = status_code
        self.cookies = requests.cookies.RequestsCookieJar()


class HeaderAuditRegressionTests(unittest.TestCase):
    def _audit(self, response, url="https://example.com"):
        with patch("tools.header_security_audit.requests.request", return_value=response):
            return header_security_audit(url)

    def test_wildcard_subdomain_is_not_treated_as_wildcard(self):
        response = FakeAuditResponse(
            "https://example.com",
            {"Content-Security-Policy": "default-src 'self'; script-src https://*.example.com"},
        )

        result = self._audit(response)
        issues = {finding["issue"] for finding in result["findings"]}

        self.assertNotIn("wildcard source allows every host", issues)

    def test_real_wildcard_is_reported(self):
        response = FakeAuditResponse(
            "https://example.com",
            {"Content-Security-Policy": "default-src 'self'; script-src *"},
        )

        result = self._audit(response)
        issues = {finding["issue"] for finding in result["findings"]}

        self.assertIn("wildcard source allows every host", issues)

    def test_unsafe_inline_is_high_without_nonce(self):
        response = FakeAuditResponse(
            "https://example.com",
            {"Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'"},
        )

        result = self._audit(response)
        findings = {finding["issue"]: finding["severity"] for finding in result["findings"]}

        self.assertEqual(
            findings["'unsafe-inline' allows injected inline script"], "high"
        )

    def test_redirect_downgrade_is_reported(self):
        history = [FakeAuditResponse("https://example.com/", {"Location": "http://example.com/"})]
        response = FakeAuditResponse("http://example.com/", {}, history=history)

        result = self._audit(response, url="https://example.com/")
        issues = {finding["issue"] for finding in result["findings"]}

        self.assertIn("redirect chain downgrades HTTPS to HTTP", issues)
        self.assertEqual(result["redirect_analysis"]["downgrades"][0]["to"], "http://example.com/")


if __name__ == "__main__":
    unittest.main()
