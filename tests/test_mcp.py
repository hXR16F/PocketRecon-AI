import asyncio
import json
import unittest
from unittest.mock import patch

import requests
from fastmcp import Client

from pocket_recon_mcp import PocketReconClient, setup_mcp
from tests.support import local_server


class FakeClient:
    def __init__(self):
        self.calls = []

    def get(self, endpoint):
        self.calls.append(("GET", endpoint))
        return {"success": True, "result": {"endpoint": endpoint}}

    def post(self, endpoint, payload):
        self.calls.append(("POST", endpoint, payload))
        return {"success": True, "result": {"endpoint": endpoint, "payload": payload}}


async def _with_client(mcp, callback):
    async with Client(mcp) as client:
        return await callback(client)


def run(mcp, callback):
    return asyncio.run(_with_client(mcp, callback))


class McpRegistrationTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeClient()
        self.mcp = setup_mcp(self.fake)

    def test_expected_tools_are_registered(self):
        tools = run(self.mcp, lambda client: client.list_tools())
        names = {tool.name for tool in tools}

        self.assertEqual(len(tools), 23)
        self.assertTrue({
            "health_check", "scope_check", "scope_list", "cookie_audit",
            "cors_test", "email_security", "security_txt", "thirdparty_inventory",
        }.issubset(names))

    def test_annotations_distinguish_read_only_tools(self):
        tools = run(self.mcp, lambda client: client.list_tools())
        by_name = {tool.name: tool for tool in tools}

        self.assertTrue(by_name["cookie_audit"].annotations.readOnlyHint)
        self.assertTrue(by_name["scope_check"].annotations.readOnlyHint)
        self.assertFalse(by_name["curl"].annotations.readOnlyHint)
        self.assertFalse(by_name["http_request"].annotations.readOnlyHint)

    def test_scope_check_calls_the_expected_endpoint(self):
        run(self.mcp, lambda client: client.call_tool(
            "scope_check", {"target": "example.com"}
        ))

        self.assertEqual(
            self.fake.calls[-1],
            ("POST", "/api/scope/check", {"target": "example.com"}),
        )

    def test_health_check_uses_get(self):
        run(self.mcp, lambda client: client.call_tool("health_check", {}))

        self.assertEqual(self.fake.calls[-1], ("GET", "/api/health"))

    def test_cookie_audit_payload(self):
        run(self.mcp, lambda client: client.call_tool(
            "cookie_audit", {"url": "https://example.com", "timeout": 5}
        ))

        self.assertEqual(
            self.fake.calls[-1],
            ("POST", "/api/cookies", {"url": "https://example.com", "timeout": 5}),
        )

    def test_thirdparty_payload(self):
        run(self.mcp, lambda client: client.call_tool(
            "thirdparty_inventory",
            {"url": "https://example.com", "max_resources": 10, "timeout": 5},
        ))

        self.assertEqual(
            self.fake.calls[-1],
            ("POST", "/api/thirdparty", {
                "url": "https://example.com",
                "max_resources": 10,
                "timeout": 5,
            }),
        )


class ClientErrorTests(unittest.TestCase):
    def test_unreachable_backend_returns_actionable_error(self):
        client = PocketReconClient("http://127.0.0.1:9", timeout=2)

        with patch.object(
            requests.Session,
            "request",
            side_effect=requests.ConnectionError("connection refused"),
        ):
            result = client.get("/api/health")

        self.assertFalse(result["success"])
        self.assertIn("Cannot reach the PocketRecon backend", result["error"])
        self.assertEqual(result["server"], "http://127.0.0.1:9")

    def test_backend_error_body_is_preserved(self):
        def forbidden(handler):
            body = json.dumps({"success": False, "error": "target is out of scope"})
            return 403, [("Content-Type", "application/json")], body

        with local_server({"/api/ping": forbidden}) as base:
            result = PocketReconClient(base, timeout=5).post("/api/ping", {"target": "x"})

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "target is out of scope")


if __name__ == "__main__":
    unittest.main()
