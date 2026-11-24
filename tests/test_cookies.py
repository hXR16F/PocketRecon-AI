import json
import unittest
from http.cookies import SimpleCookie

from tests.support import local_server, scope_env
from tools.cookies import _audit_cookie, cookie_audit


def _cookies_route(handler):
    return 200, [
        ("Content-Type", "text/plain"),
        ("Set-Cookie", "sessionid=abc123; Path=/; HttpOnly"),
        ("Set-Cookie", "__Host-token=xyz; Path=/; Secure; HttpOnly; SameSite=None; Domain=example.com"),
        ("Set-Cookie", "prefs=en-GB-pref; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=999999999"),
    ], b"ok"


def _redirect_route(handler):
    return 302, [
        ("Location", "/cookies"),
        ("Set-Cookie", "hop=1; Path=/; Secure; HttpOnly; SameSite=Strict"),
    ], b""


def _out_of_scope_redirect(handler):
    return 302, [
        ("Location", "http://blocked.example/cookies"),
        ("Set-Cookie", "hop=1; Path=/; Secure; HttpOnly; SameSite=Strict"),
    ], b""


class CookieAuditTests(unittest.TestCase):
    def test_flags_insecure_and_prefix_violations(self):
        routes = {"/cookies": _cookies_route}

        with local_server(routes) as base:
            result = cookie_audit(base + "/cookies")

        self.assertEqual(result["cookie_count"], 3)
        self.assertEqual(result["status_code"], 200)

        by_name = {cookie["name"]: cookie for cookie in result["cookies"]}
        session = by_name["sessionid"]
        self.assertFalse(session["secure"])
        self.assertTrue(session["httponly"])
        self.assertIsNone(session["samesite"])

        host_cookie = by_name["__Host-token"]
        issues = {finding["issue"] for finding in host_cookie["findings"]}
        self.assertIn("__Host- cookie sets a Domain attribute", issues)
        self.assertIn("cookie Domain does not cover the responding host", issues)

        prefs = by_name["prefs"]
        issues = {finding["issue"] for finding in prefs["findings"]}
        self.assertIn("cookie lifetime exceeds 400 days (browser cap)", issues)

    def test_values_are_never_returned(self):
        routes = {"/cookies": _cookies_route}

        with local_server(routes) as base:
            result = cookie_audit(base + "/cookies")

        serialised = json.dumps(result)

        for secret in ("abc123", "xyz", "en-GB-pref"):
            self.assertNotIn(secret, serialised)

        lengths = {cookie["name"]: cookie["value_length"] for cookie in result["cookies"]}
        self.assertEqual(lengths["sessionid"], len("abc123"))

    def test_cookie_from_redirect_hop_is_included(self):
        routes = {"/hop1": _redirect_route, "/cookies": _cookies_route}

        with local_server(routes) as base:
            result = cookie_audit(base + "/hop1")

        names = [cookie["name"] for cookie in result["cookies"]]
        self.assertIn("hop", names)
        self.assertIn("sessionid", names)

    def test_redirect_outside_scope_is_not_followed(self):
        with local_server({"/out": _out_of_scope_redirect}) as base:
            with scope_env(POCKETRECON_SCOPE="127.0.0.1"):
                result = cookie_audit(base + "/out")

        self.assertEqual(result["redirect_blocked"], "http://blocked.example/cookies")
        self.assertEqual(result["redirect_count"], 0)
        self.assertEqual([cookie["name"] for cookie in result["cookies"]], ["hop"])

    def test_samesite_none_without_secure_is_high(self):
        jar = SimpleCookie()
        jar.load("token=value; Path=/; SameSite=None; HttpOnly")

        entry = _audit_cookie(jar["token"], "https://example.com/", True)
        issues = {finding["issue"]: finding["severity"] for finding in entry["findings"]}

        self.assertEqual(
            issues["SameSite=None without Secure is rejected by browsers"],
            "high",
        )

    def test_secure_host_prefixed_cookie_is_clean(self):
        jar = SimpleCookie()
        jar.load("__Host-id=value; Path=/; Secure; HttpOnly; SameSite=Strict")

        entry = _audit_cookie(jar["__Host-id"], "https://example.com/", True)

        self.assertEqual(entry["findings"], [])
        self.assertTrue(entry["secure"])
        self.assertEqual(entry["path"], "/")


if __name__ == "__main__":
    unittest.main()
