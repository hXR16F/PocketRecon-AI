import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tests.support import local_server
from tools import USER_AGENTS, random_user_agent
from tools.cookies import cookie_audit
from tools.curl import curl_request
from tools.header_security_audit import header_security_audit
from tools.http_client import HttpClient


def _capture(seen):
    def route(handler):
        seen.append(handler.headers.get("User-Agent"))
        return 200, [("Content-Type", "text/plain")], b"ok"

    return route


class UserAgentPoolTests(unittest.TestCase):
    def test_pool_is_browser_like(self):
        self.assertGreaterEqual(len(USER_AGENTS), 8)

        for agent in USER_AGENTS:
            self.assertTrue(agent.startswith("Mozilla/5.0"), agent)
            self.assertNotIn("python-requests", agent.lower())

    def test_random_user_agent_varies(self):
        values = {random_user_agent() for _ in range(60)}
        self.assertGreater(len(values), 1)


class UserAgentRotationTests(unittest.TestCase):
    def test_cookie_audit_picks_a_new_agent_each_call(self):
        seen = []

        with local_server({"/c": _capture(seen)}) as base:
            with patch("tools.cookies.random_user_agent", side_effect=["UA-ONE", "UA-TWO"]):
                cookie_audit(base + "/c")
                cookie_audit(base + "/c")

        self.assertEqual(seen, ["UA-ONE", "UA-TWO"])

    def test_header_audit_picks_a_new_agent_each_call(self):
        seen = []

        with local_server({"/h": _capture(seen)}) as base:
            with patch(
                "tools.header_security_audit.random_user_agent",
                side_effect=["HA-ONE", "HA-TWO"],
            ):
                header_security_audit(base + "/h")
                header_security_audit(base + "/h")

        self.assertEqual(seen, ["HA-ONE", "HA-TWO"])

    def test_http_client_sends_a_browser_agent(self):
        seen = []

        with local_server({"/x": _capture(seen)}) as base:
            HttpClient(allow_private_networks=True).request("GET", base + "/x")

        self.assertTrue(seen[0].startswith("Mozilla/5.0"), seen[0])

    def test_http_client_respects_an_explicit_agent(self):
        seen = []

        with local_server({"/x": _capture(seen)}) as base:
            HttpClient(allow_private_networks=True).request(
                "GET", base + "/x", headers={"User-Agent": "Custom/1.0"}
            )

        self.assertEqual(seen[0], "Custom/1.0")

    def test_curl_sets_a_browser_agent_by_default(self):
        completed = SimpleNamespace(returncode=0, stdout="body__STATUS__:200", stderr="")

        with patch("tools.curl.subprocess.run", return_value=completed) as run:
            curl_request("http://127.0.0.1/")

        command = run.call_args.args[0]
        self.assertIn("-A", command)
        agent = command[command.index("-A") + 1]
        self.assertTrue(agent.startswith("Mozilla/5.0"))

    def test_curl_keeps_an_explicit_agent(self):
        completed = SimpleNamespace(returncode=0, stdout="body__STATUS__:200", stderr="")

        with patch("tools.curl.subprocess.run", return_value=completed) as run:
            curl_request("http://127.0.0.1/", headers=["User-Agent: Custom/1.0"])

        command = run.call_args.args[0]
        self.assertNotIn("-A", command)


if __name__ == "__main__":
    unittest.main()
