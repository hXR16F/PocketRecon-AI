import unittest

from tests.support import local_server
from tools.security_txt import security_txt


def _text_route(body, content_type="text/plain; charset=utf-8"):
    def route(handler):
        return 200, [("Content-Type", content_type)], body.encode("utf-8")

    return route


def _not_found(handler):
    return 404, [("Content-Type", "text/plain")], b"not found"


VALID = """Contact: mailto:security@example.com
Contact: https://example.com/security
Expires: 2999-01-01T00:00:00Z
Preferred-Languages: en
Canonical: https://example.com/.well-known/security.txt
"""


class SecurityTxtTests(unittest.TestCase):
    def test_valid_file_has_no_high_or_medium_findings(self):
        routes = {"/.well-known/security.txt": _text_route(VALID)}

        with local_server(routes) as base:
            result = security_txt(base)

        self.assertTrue(result["found"])
        self.assertEqual(result["contacts"], [
            "mailto:security@example.com",
            "https://example.com/security",
        ])
        self.assertEqual(result["summary"]["high"], 0)
        self.assertEqual(result["summary"]["medium"], 0)

    def test_expired_file_is_high(self):
        body = VALID.replace("2999-01-01T00:00:00Z", "2020-01-01T00:00:00Z")
        routes = {"/.well-known/security.txt": _text_route(body)}

        with local_server(routes) as base:
            result = security_txt(base)

        issues = {finding["issue"] for finding in result["findings"]}
        self.assertIn("security.txt has expired", issues)

    def test_missing_contact_and_expires(self):
        routes = {"/.well-known/security.txt": _text_route("Preferred-Languages: en\n")}

        with local_server(routes) as base:
            result = security_txt(base)

        issues = {finding["issue"]: finding["severity"] for finding in result["findings"]}
        self.assertEqual(issues["security.txt has no Contact field"], "high")
        self.assertEqual(issues["security.txt has no Expires field"], "medium")

    def test_legacy_path_is_used_as_fallback(self):
        routes = {
            "/.well-known/security.txt": _not_found,
            "/security.txt": _text_route(VALID),
        }

        with local_server(routes) as base:
            result = security_txt(base)

        self.assertTrue(result["found"])
        self.assertTrue(result["source_url"].endswith("/security.txt"))
        self.assertFalse(result["source_url"].endswith("/.well-known/security.txt"))

    def test_missing_file_is_reported(self):
        with local_server({}) as base:
            result = security_txt(base)

        self.assertFalse(result["found"])
        self.assertEqual(result["summary"]["medium"], 1)

    def test_redirect_to_another_host_is_not_followed(self):
        def redirect(handler):
            return 302, [("Location", "http://other.example/security.txt")], b""

        routes = {"/.well-known/security.txt": redirect}

        with local_server(routes) as base:
            result = security_txt(base)

        self.assertFalse(result["found"])
        self.assertTrue(any("blocked_redirect" in hop for hop in result["attempts"][0]["hops"]))

    def test_html_content_type_is_flagged(self):
        routes = {"/.well-known/security.txt": _text_route(VALID, "text/html")}

        with local_server(routes) as base:
            result = security_txt(base)

        issues = {finding["issue"] for finding in result["findings"]}
        self.assertIn("security.txt was served as HTML", issues)

    def test_rejects_non_http_input(self):
        result = security_txt("ftp://example.com")
        self.assertIn("error", result)


if __name__ == "__main__":
    unittest.main()
