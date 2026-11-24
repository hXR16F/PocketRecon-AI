import base64
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tools.email_security import email_security

GOOD_KEY = base64.b64encode(b"\x30" * 270).decode("ascii")

GOOD_TXT = {
    "example.com": ["v=spf1 include:_spf.example.com -all"],
    "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    "default._domainkey.example.com": ["v=DKIM1; k=rsa; p=" + GOOD_KEY],
    "_mta-sts.example.com": ["v=STSv1; id=20240101"],
    "_smtp._tls.example.com": ["v=TLSRPTv1; rua=mailto:tls@example.com"],
}

GOOD_POLICY = SimpleNamespace(
    url="https://mta-sts.example.com/.well-known/mta-sts.txt",
    status_code=200,
    text="version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800\n",
)


def run_check(txt=None, mx=("mail.example.com",), ds=("ds",), null_mx=False, policy=GOOD_POLICY):
    records = txt if txt is not None else GOOD_TXT

    def fake_txt(name):
        return records.get(name, []), None

    def fake_resolve(name, rtype):
        if rtype == "MX":
            if null_mx:
                return [SimpleNamespace(exchange=".")], None
            return [SimpleNamespace(exchange=host + ".") for host in mx], None
        if rtype == "DS":
            return [object() for _ in ds], None
        return [], None

    with patch("tools.email_security._txt", side_effect=fake_txt), \
         patch("tools.email_security._resolve", side_effect=fake_resolve), \
         patch("tools.email_security.requests.get", return_value=policy):
        return email_security("example.com")


class EmailSecurityTests(unittest.TestCase):
    def test_good_configuration_has_no_high_or_medium(self):
        result = run_check()

        self.assertEqual(result["summary"]["high"], 0)
        self.assertEqual(result["summary"]["medium"], 0)
        self.assertEqual(result["dmarc"]["policy"], "reject")
        self.assertTrue(result["spf"]["found"])
        self.assertTrue(result["mta_sts"]["found"])

    def test_missing_spf_and_dmarc_are_high(self):
        result = run_check(txt={})

        issues = {finding["issue"]: finding["severity"] for finding in result["findings"]}
        self.assertEqual(issues["no SPF record"], "high")
        self.assertEqual(issues["no DMARC record"], "high")

    def test_permissive_spf_all_is_high(self):
        result = run_check(txt={
            "example.com": ["v=spf1 +all"],
            "_dmarc.example.com": ["v=DMARC1; p=reject"],
        })

        issues = {finding["issue"] for finding in result["findings"]}
        self.assertIn("SPF ends with +all", issues)

    def test_spf_lookup_limit(self):
        includes = " ".join(f"include:spf{i}.example.com" for i in range(11))
        result = run_check(txt={
            "example.com": [f"v=spf1 {includes} -all"],
            "_dmarc.example.com": ["v=DMARC1; p=reject"],
        })

        issues = {finding["issue"] for finding in result["findings"]}
        self.assertIn("SPF exceeds the 10-DNS-lookup limit", issues)

    def test_multiple_spf_records_are_high(self):
        result = run_check(txt={
            "example.com": ["v=spf1 -all", "v=spf1 include:x.example.com -all"],
            "_dmarc.example.com": ["v=DMARC1; p=reject"],
        })

        issues = {finding["issue"] for finding in result["findings"]}
        self.assertIn("multiple SPF records", issues)

    def test_dmarc_none_is_medium(self):
        result = run_check(txt={
            "example.com": GOOD_TXT["example.com"],
            "_dmarc.example.com": ["v=DMARC1; p=none"],
        })

        findings = {finding["issue"]: finding["severity"] for finding in result["findings"]}
        self.assertEqual(findings["DMARC policy is p=none"], "medium")

    def test_revoked_dkim_key_is_informational(self):
        result = run_check(txt={
            "example.com": GOOD_TXT["example.com"],
            "_dmarc.example.com": GOOD_TXT["_dmarc.example.com"],
            "default._domainkey.example.com": ["v=DKIM1; p="],
        })

        dkim_findings = [f for f in result["findings"] if f["check"] == "dkim"]
        self.assertEqual(len(dkim_findings), 1)
        self.assertEqual(dkim_findings[0]["severity"], "info")

    def test_mta_sts_testing_mode_is_low(self):
        policy = SimpleNamespace(
            url="https://mta-sts.example.com/.well-known/mta-sts.txt",
            status_code=200,
            text="version: STSv1\nmode: testing\nmx: mail.example.com\nmax_age: 604800\n",
        )
        result = run_check(policy=policy)

        findings = {finding["issue"]: finding["severity"] for finding in result["findings"]}
        self.assertEqual(findings["MTA-STS is still in testing mode"], "low")

    def test_mta_sts_redirect_is_not_followed(self):
        policy = SimpleNamespace(
            url="https://mta-sts.example.com/.well-known/mta-sts.txt",
            status_code=302,
            text="",
        )
        result = run_check(policy=policy)

        findings = {finding["issue"]: finding["severity"] for finding in result["findings"]}
        self.assertEqual(findings["MTA-STS policy is not reachable"], "medium")

    def test_null_mx_is_informational(self):
        result = run_check(null_mx=True)

        findings = {finding["issue"]: finding["severity"] for finding in result["findings"]}
        self.assertEqual(
            findings["domain publishes a null MX (it does not accept mail)"],
            "info",
        )
        self.assertEqual(result["summary"]["high"], 0)


if __name__ == "__main__":
    unittest.main()
