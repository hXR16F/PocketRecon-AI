import unittest
from unittest.mock import patch

from tools.curl import curl_request
from tools.netcat import netcat_connect
from tools.nmap import run_nmap
from tools.ping import ping_target
from tools.traceroute import trace_route
from tools.whatweb import run_whatweb


class MissingBinaryTests(unittest.TestCase):
    """A minimal host without the external tools must not crash the backend."""

    def test_each_tool_returns_an_error_instead_of_raising(self):
        with patch("subprocess.run", side_effect=FileNotFoundError("missing")):
            results = {
                "ping": ping_target("127.0.0.1", 1),
                "traceroute": trace_route("127.0.0.1"),
                "nmap": run_nmap("127.0.0.1", ""),
                "netcat": netcat_connect("127.0.0.1", 1),
                "curl": curl_request("http://127.0.0.1/"),
                "whatweb": run_whatweb("http://127.0.0.1/"),
            }

        for name, result in results.items():
            with self.subTest(tool=name):
                self.assertIn("error", result)

        self.assertEqual(results["netcat"]["status"], "error")
        self.assertFalse(results["curl"]["success"])


if __name__ == "__main__":
    unittest.main()
