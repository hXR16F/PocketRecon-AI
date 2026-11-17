import contextlib
import os
import tempfile
import unittest

from tools.scope import (
    ScopeError,
    check_scope,
    extract_host,
    extract_target,
    is_enforced,
    list_scope,
)


@contextlib.contextmanager
def scope_env(**values):
    keys = ("POCKETRECON_SCOPE", "POCKETRECON_SCOPE_FILE")
    previous = {key: os.environ.get(key) for key in keys}

    for key in keys:
        os.environ.pop(key, None)
    os.environ.update(values)

    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class ScopeDisabledTests(unittest.TestCase):
    def test_no_configuration_allows_everything(self):
        with scope_env():
            self.assertFalse(is_enforced())
            verdict = check_scope("anything.example")
            self.assertTrue(verdict["allowed"])
            self.assertFalse(verdict["enforced"])

    def test_empty_configuration_is_not_enforced(self):
        with scope_env(POCKETRECON_SCOPE="   "):
            self.assertFalse(is_enforced())


class ScopeMatchingTests(unittest.TestCase):
    def test_bare_domain_covers_subdomains(self):
        with scope_env(POCKETRECON_SCOPE="example.com"):
            self.assertTrue(check_scope("example.com")["allowed"])
            self.assertTrue(check_scope("api.example.com")["allowed"])
            self.assertTrue(check_scope("https://api.example.com/x?y=1")["allowed"])
            self.assertFalse(check_scope("notexample.com")["allowed"])
            self.assertFalse(check_scope("example.com.evil.test")["allowed"])

    def test_exact_rule_does_not_cover_subdomains(self):
        with scope_env(POCKETRECON_SCOPE="=example.com"):
            self.assertTrue(check_scope("example.com")["allowed"])
            self.assertFalse(check_scope("api.example.com")["allowed"])

    def test_wildcard_rule(self):
        with scope_env(POCKETRECON_SCOPE="*.corp.example"):
            self.assertTrue(check_scope("corp.example")["allowed"])
            self.assertTrue(check_scope("vpn.corp.example")["allowed"])
            self.assertFalse(check_scope("other.example")["allowed"])

    def test_cidr_rule_matches_addresses(self):
        with scope_env(POCKETRECON_SCOPE="10.0.0.0/8"):
            self.assertTrue(check_scope("10.1.2.3")["allowed"])
            self.assertFalse(check_scope("192.168.1.1")["allowed"])

    def test_network_target_must_be_contained(self):
        with scope_env(POCKETRECON_SCOPE="10.0.0.0/8"):
            self.assertTrue(check_scope("10.1.0.0/16")["allowed"])
            self.assertFalse(check_scope("10.0.0.0/7")["allowed"])

    def test_host_and_port(self):
        with scope_env(POCKETRECON_SCOPE="example.com"):
            self.assertTrue(check_scope("example.com:8443")["allowed"])

    def test_ipv6(self):
        with scope_env(POCKETRECON_SCOPE="2001:db8::/32"):
            self.assertTrue(check_scope("2001:db8::1")["allowed"])
            self.assertFalse(check_scope("2001:db9::1")["allowed"])

    def test_invalid_rule_is_rejected(self):
        with scope_env(POCKETRECON_SCOPE="bad rule!"):
            with self.assertRaises(ScopeError):
                check_scope("example.com")


class ScopeFileTests(unittest.TestCase):
    def test_file_configuration(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("# internal only\nexample.com\n10.0.0.0/8\n")
            path = handle.name

        try:
            with scope_env(POCKETRECON_SCOPE_FILE=path):
                scope = list_scope()
                self.assertTrue(scope["enforced"])
                self.assertEqual(scope["count"], 2)
                self.assertEqual(scope["source"], path)
                self.assertTrue(check_scope("api.example.com")["allowed"])
                self.assertFalse(check_scope("evil.test")["allowed"])
        finally:
            os.unlink(path)

    def test_environment_wins_over_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("file.example\n")
            path = handle.name

        try:
            with scope_env(POCKETRECON_SCOPE="env.example", POCKETRECON_SCOPE_FILE=path):
                self.assertEqual(list_scope()["source"], "environment")
                self.assertTrue(check_scope("env.example")["allowed"])
                self.assertFalse(check_scope("file.example")["allowed"])
        finally:
            os.unlink(path)


class ExtractionTests(unittest.TestCase):
    def test_extract_target_prefers_target_field(self):
        self.assertEqual(extract_target({"target": "a", "url": "b"}), "a")

    def test_extract_target_falls_back(self):
        self.assertEqual(extract_target({"url": "https://example.com"}), "https://example.com")
        self.assertIsNone(extract_target({"query": "x"}))

    def test_extract_host(self):
        self.assertEqual(extract_host("https://example.com/path")[1], "example.com")
        self.assertEqual(extract_host("example.com:443")[1], "example.com")
        self.assertEqual(extract_host("10.0.0.1")[0], "ip")


if __name__ == "__main__":
    unittest.main()
