"""Opt-in target allowlist shared by the backend API and the MCP tools.

The allowlist is configured by the human operator, never by the model:

    POCKETRECON_SCOPE="example.com,*.corp.example,10.0.0.0/8"
    POCKETRECON_SCOPE_FILE="/etc/pocketrecon/scope.txt"

When POCKETRECON_SCOPE is set it takes precedence over the file. Both accept
comma- or newline-separated entries and ``#`` comments. Supported rules:

    example.com          host and every subdomain
    =example.com         exact host only
    *.example.com        same as example.com
    10.0.0.0/8           IPv4/IPv6 network (targets must be inside it)
    203.0.113.7          exact address

An empty or unset configuration disables enforcement so the default behaviour
of the project does not change. ``scope_check`` only reads the configuration;
there is deliberately no tool that can widen it.
"""

import ipaddress
import os
from pathlib import Path
from urllib.parse import urlsplit

ENV_RULES = "POCKETRECON_SCOPE"
ENV_FILE = "POCKETRECON_SCOPE_FILE"

# Request-body fields that carry the target of an active tool.
TARGET_FIELDS = ("target", "url", "domain", "ip", "host")


class ScopeError(ValueError):
    """Raised when a scope rule cannot be parsed."""


def _parse_rules(text):
    rules = []

    for raw in text.replace(",", "\n").splitlines():
        line = raw.split("#", 1)[0].strip()

        if not line:
            continue

        rules.append(_validate_rule(line))

    return rules


def _validate_rule(rule):
    candidate = rule[1:] if rule.startswith("=") else rule

    if candidate.startswith("*."):
        candidate = candidate[2:] or "."

    if "/" in candidate:
        try:
            ipaddress.ip_network(candidate, strict=False)
        except ValueError as exc:
            raise ScopeError(f"invalid network rule: {rule}") from exc
        return rule

    if not candidate or any(ch.isspace() for ch in candidate):
        raise ScopeError(f"invalid scope rule: {rule}")

    return rule


def load_rules():
    """Return ``(rules, source)`` for the active configuration."""

    env_value = os.environ.get(ENV_RULES, "").strip()

    if env_value:
        return _parse_rules(env_value), "environment"

    path_value = os.environ.get(ENV_FILE, "").strip()

    if path_value:
        path = Path(path_value).expanduser()

        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise ScopeError(f"cannot read scope file {path}: {exc}") from exc

        return _parse_rules(text), str(path)

    return [], None


def is_enforced():
    """True when the operator configured a non-empty allowlist."""

    return bool(load_rules()[0])


def extract_host(target):
    """Return ``(kind, value)`` where kind is ``ip``, ``network`` or ``host``."""

    if not isinstance(target, str) or not target.strip():
        raise ScopeError("target is empty")

    value = target.strip()

    try:
        return "ip", ipaddress.ip_address(value)
    except ValueError:
        pass

    try:
        return "network", ipaddress.ip_network(value, strict=False)
    except ValueError:
        pass

    if "://" in value:
        host = urlsplit(value).hostname
    else:
        host = urlsplit("//" + value).hostname

    if not host:
        raise ScopeError(f"cannot extract a host from target: {target}")

    return "host", host.lower().rstrip(".")


def _matches(rule, kind, value):
    exact = rule.startswith("=")
    candidate = rule[1:] if exact else rule

    if candidate.startswith("*."):
        candidate = candidate[2:]
        exact = False

    if "/" in candidate:
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            return False

        if kind == "network":
            return value.subnet_of(network)

        if kind == "ip":
            return value in network

        return False

    if kind == "ip":
        try:
            return value == ipaddress.ip_address(candidate)
        except ValueError:
            return False

    if kind != "host":
        return False

    candidate = candidate.lower().rstrip(".")

    if exact:
        return value == candidate

    return value == candidate or value.endswith("." + candidate)


def check_scope(target):
    """Return the allowlist verdict for a target string.

    When no allowlist is configured the target is allowed and ``enforced`` is
    false, preserving the project's previous behaviour.
    """

    rules, source = load_rules()

    if not rules:
        return {
            "target": target,
            "allowed": True,
            "enforced": False,
            "matched": None,
            "source": source,
            "reason": "no allowlist configured; all targets are allowed",
        }

    kind, value = extract_host(target)

    for rule in rules:
        if _matches(rule, kind, value):
            return {
                "target": target,
                "allowed": True,
                "enforced": True,
                "matched": rule,
                "source": source,
                "reason": f"matched allowlist rule: {rule}",
            }

    return {
        "target": target,
        "allowed": False,
        "enforced": True,
        "matched": None,
        "source": source,
        "reason": "target is not covered by the configured allowlist",
    }


def list_scope():
    """Describe the active allowlist without exposing anything else."""

    rules, source = load_rules()

    return {
        "enforced": bool(rules),
        "source": source,
        "count": len(rules),
        "rules": rules,
    }


def is_allowed(target):
    """Boolean wrapper used by tools that re-check redirect hops.

    Invalid configuration fails closed so a broken allowlist never silently
    turns into an open one.
    """

    try:
        return check_scope(target)["allowed"]
    except ScopeError:
        return False


def extract_target(payload):
    """Pick the first target-bearing field from a request body."""

    if not isinstance(payload, dict):
        return None

    for field in TARGET_FIELDS:
        value = payload.get(field)

        if isinstance(value, str) and value.strip():
            return value.strip()

    return None
