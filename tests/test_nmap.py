import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tools.nmap import run_nmap


class NmapDefaultsTests(unittest.TestCase):
    def _command(self, **overrides):
        completed = SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch("tools.nmap.subprocess.run", return_value=completed) as run:
            run_nmap(
                "127.0.0.1",
                "",
                scan_type="tcp",
                top_ports_count=None,
                **overrides,
            )

        return run.call_args.args[0]

    def test_os_detection_is_off_by_default(self):
        command = self._command()

        self.assertNotIn("-O", command)
        self.assertIn("-sV", command)
        self.assertIn("-sT", command)

    def test_os_detection_can_be_requested(self):
        command = self._command(os_detection=True)

        self.assertIn("-O", command)

    def test_service_detection_can_be_disabled(self):
        command = self._command(service_detection=False)

        self.assertNotIn("-sV", command)


if __name__ == "__main__":
    unittest.main()
