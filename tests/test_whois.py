import unittest
from unittest.mock import patch

from tools.whois import _legacy_lookup, whois_lookup


RDAP_PAYLOAD = {
    "ldhName": "zaktabyte.dev",
    "handle": "E18812B32-DEV",
    "status": ["client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "2026-09-22T08:54:04.640Z"},
        {"eventAction": "expiration", "eventDate": "2027-09-22T08:54:04.640Z"},
    ],
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": [
                "vcard",
                [
                    ["version", {}, "text", "4.0"],
                    ["fn", {}, "text", "Google LLC"],
                ],
            ],
        }
    ],
    "nameservers": [{"ldhName": "NS1.EXAMPLE.COM."}],
    "secureDNS": {"delegationSigned": True},
}


class FakeRdapResponse:
    def __init__(self, payload, status=200, url="https://pubapi.registry.google/rdap/domain/zaktabyte.dev"):
        self._payload = payload
        self.status_code = status
        self.url = url
        self.text = "{}"

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeRecord(dict):
    text = "raw whois text"


class LegacyWhoisParsingTests(unittest.TestCase):
    def test_dict_items_are_read_instead_of_dir(self):
        record = FakeRecord(
            domain_name="EXAMPLE.COM",
            registrar="Example Registrar",
            name_servers=["NS1.EXAMPLE.COM", "NS2.EXAMPLE.COM"],
            creation_date="2020-01-01",
            expiration_date="2030-01-01",
        )

        with patch("whois.whois", return_value=record):
            result, error = _legacy_lookup("example.com")

        self.assertIsNone(error)
        self.assertEqual(result["parsed"]["domain_name"], "EXAMPLE.COM")
        self.assertEqual(result["parsed"]["registrar"], "Example Registrar")
        self.assertEqual(
            result["parsed"]["nameservers"],
            ["NS1.EXAMPLE.COM", "NS2.EXAMPLE.COM"],
        )
        self.assertEqual(result["parsed"]["events"]["registration"], "2020-01-01")
        self.assertEqual(result["parsed"]["events"]["expiration"], "2030-01-01")
        self.assertEqual(result["raw"], "raw whois text")


class WhoisFallbackTests(unittest.TestCase):
    LEGACY_ERROR = "Socket not responding: [Errno 11001] getaddrinfo failed"

    def test_falls_back_to_rdap_when_port_43_fails(self):
        with patch("tools.whois._legacy_lookup", return_value=(None, self.LEGACY_ERROR)), \
             patch("tools.whois.requests.get", return_value=FakeRdapResponse(RDAP_PAYLOAD)) as get:
            result = whois_lookup("zaktabyte.dev")

        self.assertEqual(result["source"], "rdap")
        self.assertEqual(result["domain"], "zaktabyte.dev")
        self.assertEqual(result["parsed"]["registrar"], "Google LLC")
        self.assertEqual(result["parsed"]["nameservers"], ["ns1.example.com"])
        self.assertEqual(
            result["parsed"]["events"]["registration"], "2026-09-22T08:54:04.640Z"
        )
        self.assertTrue(result["parsed"]["dnssec"])
        self.assertIn("Socket not responding", result["fallback_reason"])
        self.assertEqual(get.call_count, 1)

    def test_uses_legacy_whois_when_it_succeeds(self):
        legacy = {
            "parsed": {"domain_name": "EXAMPLE.COM", "registrar": "RESERVED"},
            "raw": "raw whois text",
        }

        with patch("tools.whois._legacy_lookup", return_value=(legacy, None)), \
             patch("tools.whois.requests.get") as get:
            result = whois_lookup("example.com")

        self.assertEqual(result["source"], "whois")
        self.assertEqual(result["parsed"]["domain_name"], "EXAMPLE.COM")
        self.assertEqual(result["raw_text"], "raw whois text")
        get.assert_not_called()

    def test_combines_both_errors_when_everything_fails(self):
        with patch("tools.whois._legacy_lookup", return_value=(None, "legacy down")), \
             patch("tools.whois.requests.get", return_value=FakeRdapResponse({}, status=503)):
            result = whois_lookup("example.com")

        self.assertIn("error", result)
        self.assertIn("legacy down", result["error"])
        self.assertIn("RDAP returned HTTP 503", result["error"])

    def test_invalid_json_from_rdap_is_reported(self):
        with patch("tools.whois._legacy_lookup", return_value=(None, "legacy down")), \
             patch("tools.whois.requests.get", return_value=FakeRdapResponse(ValueError("bad json"))):
            result = whois_lookup("example.com")

        self.assertIn("RDAP failed", result["error"])
        self.assertIn("invalid JSON", result["error"])

    def test_rejects_non_hostname_input(self):
        result = whois_lookup("https://example.com/path")
        self.assertIn("error", result)


if __name__ == "__main__":
    unittest.main()
