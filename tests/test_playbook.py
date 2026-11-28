import asyncio
import unittest
from unittest.mock import patch

from pocket_recon_mcp import FALLBACK_INSTRUCTIONS, load_instructions, setup_mcp


class _Client:
    def get(self, endpoint):
        return {"success": True}

    def post(self, endpoint, payload):
        return {"success": True}


class PlaybookTests(unittest.TestCase):
    def setUp(self):
        self.text = load_instructions()
        self.mcp = setup_mcp(_Client())

    def test_playbook_is_loaded_and_reasonable(self):
        self.assertIn("# PocketRecon-AI", self.text)
        self.assertIn("TL;DR", self.text)
        self.assertIn("Stop and ask the human", self.text)
        self.assertLess(len(self.text), 40_000)

    def test_every_registered_tool_has_a_card(self):
        tools = asyncio.run(self.mcp.list_tools())
        names = [tool.name for tool in tools]

        self.assertEqual(len(names), 23)

        for name in names:
            self.assertIn(f"`{name}`", self.text, f"playbook is missing {name}")

    def test_mcp_instructions_match_the_playbook(self):
        self.assertEqual(self.mcp.instructions, self.text)

    def test_playbook_is_exposed_as_a_resource(self):
        resources = asyncio.run(self.mcp.list_resources())
        uris = {str(resource.uri) for resource in resources}

        self.assertIn("pocketrecon://playbook", uris)

    def test_compact_mode_uses_the_short_guide(self):
        compact = setup_mcp(_Client(), compact=True)

        self.assertEqual(compact.instructions, FALLBACK_INSTRUCTIONS.strip())
        self.assertLess(len(compact.instructions), len(self.text))

    def test_fallback_when_file_is_missing(self):
        with patch("pocket_recon_mcp.PLAYBOOK_PATH") as path:
            path.read_text.side_effect = OSError("missing")
            text = load_instructions()

        self.assertIn("NON-NEGOTIABLES", text)
        self.assertIn("scope_check", text)


if __name__ == "__main__":
    unittest.main()
