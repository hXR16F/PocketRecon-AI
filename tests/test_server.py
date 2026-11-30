import unittest
from unittest.mock import patch

from pocket_recon_server import app, success
from tests.support import scope_env


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.context = app.app_context()
        self.context.push()

    def tearDown(self):
        self.context.pop()

    def test_normal_result_is_success(self):
        response, status = success({"ok": True})

        self.assertEqual(status, 200)
        self.assertEqual(response.get_json(), {"success": True, "result": {"ok": True}})

    def test_internal_error_becomes_failure(self):
        response, status = success({"url": "http://x", "error": "boom"})
        payload = response.get_json()

        self.assertEqual(status, 200)
        self.assertFalse(payload["success"])
        self.assertEqual(payload["error"], "boom")
        self.assertEqual(payload["result"]["url"], "http://x")

    def test_inner_success_false_becomes_failure(self):
        response, status = success({"success": False, "url": "http://x"})
        payload = response.get_json()

        self.assertFalse(payload["success"])
        self.assertEqual(payload["error"], "tool reported failure")


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_health_reports_endpoints_and_scope(self):
        response = self.client.get("/api/health")
        body = response.get_json()

        self.assertEqual(response.status_code, 200)
        self.assertTrue(body["success"])
        self.assertEqual(body["result"]["status"], "ok")
        self.assertIn("/api/cookies", body["result"]["endpoints"])
        self.assertIn("/api/thirdparty", body["result"]["endpoints"])
        self.assertIn("/api/scope/check", body["result"]["endpoints"])
        self.assertFalse(body["result"]["scope"]["enforced"])
        self.assertEqual(
            set(body["result"]["tools"]),
            {"curl", "ping", "traceroute", "netcat", "nmap", "whatweb"},
        )
        self.assertIn("missing_tools", body["result"])

    def test_health_reports_missing_tools(self):
        with patch("pocket_recon_server.shutil.which", return_value=None):
            response = self.client.get("/api/health")

        result = response.get_json()["result"]

        self.assertTrue(
            all(not item["available"] for item in result["tools"].values())
        )
        self.assertEqual(
            set(result["missing_tools"]),
            set(result["tools"]),
        )

    def test_missing_fields_return_400(self):
        cases = (
            ("/api/ping", {}),
            ("/api/nmap", {}),
            ("/api/netcat", {"target": "example.com"}),
            ("/api/traceroute", {}),
            ("/api/whois", {}),
            ("/api/curl", {}),
            ("/api/dirbuster", {}),
            ("/api/http_request", {"method": "GET"}),
            ("/api/whatweb", {}),
            ("/api/dns_enum", {}),
            ("/api/header_security_audit", {}),
            ("/api/cookies", {}),
            ("/api/cors", {}),
            ("/api/email_security", {}),
            ("/api/security_txt", {}),
            ("/api/thirdparty", {}),
            ("/api/cve_lookup", {}),
            ("/api/abuseipdb_checker", {}),
            ("/api/visit_website", {}),
            ("/api/web_search", {}),
        )

        for path, payload in cases:
            with self.subTest(path=path):
                response = self.client.post(path, json=payload)
                self.assertEqual(response.status_code, 400)
                body = response.get_json()
                self.assertFalse(body["success"])
                self.assertIn("Missing required field", body["error"])

    def test_scope_check_without_allowlist(self):
        with scope_env():
            response = self.client.post("/api/scope/check", json={"target": "anything.test"})

        body = response.get_json()["result"]
        self.assertTrue(body["allowed"])
        self.assertFalse(body["enforced"])

    def test_scope_enforcement_blocks_out_of_scope_target(self):
        with scope_env(POCKETRECON_SCOPE="example.com"):
            response = self.client.post("/api/ping", json={"target": "evil.test"})

        self.assertEqual(response.status_code, 403)
        body = response.get_json()
        self.assertFalse(body["success"])
        self.assertFalse(body["scope"]["allowed"])

    def test_scope_enforcement_allows_in_scope_target(self):
        with scope_env(POCKETRECON_SCOPE="example.com"):
            response = self.client.post("/api/ping", json={"target": "sub.example.com"})

        self.assertNotEqual(response.status_code, 403)

    def test_scope_list_reads_allowlist(self):
        with scope_env(POCKETRECON_SCOPE="example.com,10.0.0.0/8"):
            response = self.client.get("/api/scope/list")

        body = response.get_json()["result"]
        self.assertTrue(body["enforced"])
        self.assertEqual(body["count"], 2)

    def test_invalid_scope_rule_is_reported(self):
        with scope_env(POCKETRECON_SCOPE="bad rule!"):
            response = self.client.post("/api/scope/check", json={"target": "example.com"})

        self.assertEqual(response.status_code, 400)
        self.assertIn("invalid", response.get_json()["error"].lower())

    def test_health_is_exempt_from_scope(self):
        with scope_env(POCKETRECON_SCOPE="example.com"):
            response = self.client.get("/api/health")

        self.assertEqual(response.status_code, 200)

    def test_unknown_route_is_404(self):
        self.assertEqual(self.client.post("/api/nope", json={}).status_code, 404)


if __name__ == "__main__":
    unittest.main()
