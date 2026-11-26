import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tools.curl import curl_request
from tools.netcat import netcat_connect
from tools.nmap import run_nmap
from tools.ping import ping_target
from tools.traceroute import trace_route
from tools.whatweb import run_whatweb


class SubprocessEncodingTests(unittest.TestCase):
    """Windows defaults to cp1252, which crashes on non-cp1252 tool output."""

    def test_every_subprocess_call_forces_utf8(self):
        completed = SimpleNamespace(returncode=0, stdout="", stderr="")

        cases = (
            ("tools.ping.subprocess.run", lambda: ping_target("127.0.0.1", 1)),
            ("tools.traceroute.subprocess.run", lambda: trace_route("127.0.0.1")),
            (
                "tools.nmap.subprocess.run",
                lambda: run_nmap(
                    "127.0.0.1",
                    "",
                    scan_type="tcp",
                    os_detection=False,
                    service_detection=False,
                    top_ports_count=None,
                ),
            ),
            ("tools.netcat.subprocess.run", lambda: netcat_connect("127.0.0.1", 1)),
            ("tools.curl.subprocess.run", lambda: curl_request("http://127.0.0.1/")),
            ("tools.whatweb.subprocess.run", lambda: run_whatweb("http://127.0.0.1/")),
        )

        for target, call in cases:
            with self.subTest(target=target):
                with patch(target, return_value=completed) as run:
                    call()

                kwargs = run.call_args.kwargs
                self.assertEqual(kwargs.get("encoding"), "utf-8")
                self.assertEqual(kwargs.get("errors"), "replace")


if __name__ == "__main__":
    unittest.main()
