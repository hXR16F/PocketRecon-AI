"""Read-only CORS misconfiguration probe.

Sends a small number of GET/OPTIONS requests carrying attacker-controlled
``Origin`` headers and compares what the server reflects. It never sends
cookies, authorization headers or request bodies, and it does not follow
redirects (so the probe cannot leave the target host).
"""

import time
from urllib.parse import urlparse

import requests

try:
    from latest_user_agents import get_random_user_agent

    UA = get_random_user_agent()
    if not isinstance(UA, str):
        UA = "Mozilla/5.0"
except Exception:
    UA = "Mozilla/5.0"

TIMEOUT = 10
ATTACKER_ORIGIN = "https://pocketrecon.invalid"
NULL_ORIGIN = "null"


def _header(headers, name):
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return None


def _probe(url, method="GET", origin=None, extra_headers=None, timeout=TIMEOUT):
    headers = {"User-Agent": UA, "Accept": "*/*"}

    if origin is not None:
        headers["Origin"] = origin

    if extra_headers:
        headers.update(extra_headers)

    try:
        response = requests.request(
            method=method,
            url=url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
        )
    except Exception as exc:
        return {"error": str(exc)}

    return {
        "method": method,
        "request_origin": origin,
        "status_code": response.status_code,
        "acao": _header(response.headers, "access-control-allow-origin"),
        "acac": _header(response.headers, "access-control-allow-credentials"),
        "acam": _header(response.headers, "access-control-allow-methods"),
        "acah": _header(response.headers, "access-control-allow-headers"),
        "aceh": _header(response.headers, "access-control-expose-headers"),
        "vary": _header(response.headers, "vary"),
    }


def _add(findings, severity, issue, evidence, recommendation):
    findings.append({
        "severity": severity,
        "issue": issue,
        "evidence": evidence,
        "recommendation": recommendation,
    })


def _credentials_enabled(acac):
    return (acac or "").strip().lower() == "true"


def cors_test(url: str, timeout: int = TIMEOUT) -> dict:
    """Probe ``url`` for permissive CORS behaviour."""

    start = time.time()
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"url": url, "error": "url must be an absolute http(s) URL"}

    host = parsed.hostname
    findings = []
    probes = []

    baseline = _probe(url, timeout=timeout)
    probes.append({"name": "baseline", **baseline})

    attacker = _probe(url, origin=ATTACKER_ORIGIN, timeout=timeout)
    probes.append({"name": "attacker_origin", **attacker})

    null_probe = _probe(url, origin=NULL_ORIGIN, timeout=timeout)
    probes.append({"name": "null_origin", **null_probe})

    preflight = _probe(
        url,
        method="OPTIONS",
        origin=ATTACKER_ORIGIN,
        extra_headers={
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        },
        timeout=timeout,
    )
    probes.append({"name": "preflight", **preflight})

    subdomain = None
    try:
        import ipaddress

        ipaddress.ip_address(host)
    except ValueError:
        if host.count(".") >= 1:
            subdomain_origin = f"https://probe.{host}"
            subdomain = _probe(url, origin=subdomain_origin, timeout=timeout)
            probes.append({"name": "subdomain_origin", **subdomain})

    acao = (attacker.get("acao") or "").strip()
    acac = attacker.get("acac")

    if acao == ATTACKER_ORIGIN:
        if _credentials_enabled(acac):
            _add(
                findings,
                "high",
                "arbitrary origin is reflected with credentials",
                f"Origin: {ATTACKER_ORIGIN} -> {acao}, credentials: {acac}",
                "Allowlist exact trusted origins; never reflect the request Origin with credentials.",
            )
        else:
            _add(
                findings,
                "medium",
                "arbitrary origin is reflected",
                f"Origin: {ATTACKER_ORIGIN} -> {acao}",
                "Return Access-Control-Allow-Origin only for explicitly trusted origins.",
            )

    if acao == "*" and _credentials_enabled(acac):
        _add(
            findings,
            "high",
            "wildcard origin combined with credentials",
            f"ACAO: * and ACAC: {acac}",
            "Remove the wildcard or the credentials flag; browsers reject this combination.",
        )

    null_acao = (null_probe.get("acao") or "").strip()

    if null_acao == NULL_ORIGIN:
        _add(
            findings,
            "high",
            "null origin is allowed",
            f"Origin: null -> {null_acao}",
            "Reject the null origin; sandboxed documents can forge it.",
        )

    if acao and acao not in ("*", ATTACKER_ORIGIN):
        _add(
            findings,
            "low",
            "unexpected Access-Control-Allow-Origin value",
            f"ACAO: {acao}",
            "Verify the value is an intentional allowlist entry.",
        )

    vary = (attacker.get("vary") or "").lower()

    if acao and acao != "*" and "origin" not in vary:
        _add(
            findings,
            "medium",
            "dynamic CORS response without Vary: Origin",
            f"ACAO: {acao}, Vary: {attacker.get('vary')}",
            "Add Vary: Origin so shared caches do not serve one origin's decision to another.",
        )

    if subdomain and (subdomain.get("acao") or "").strip().endswith("." + host):
        _add(
            findings,
            "medium",
            "any subdomain of the target is trusted",
            f"Origin: https://probe.{host} -> {subdomain.get('acao')}",
            "Allowlist exact origins; a compromised subdomain would inherit access.",
        )

    preflight_acao = (preflight.get("acao") or "").strip()

    if preflight_acao == ATTACKER_ORIGIN and _credentials_enabled(preflight.get("acac")):
        _add(
            findings,
            "high",
            "preflight reflects an arbitrary origin with credentials",
            f"OPTIONS Origin: {ATTACKER_ORIGIN} -> {preflight_acao}",
            "Restrict preflight responses to trusted origins as well.",
        )

    enabled = any((probe.get("acao") or "").strip() for probe in probes)

    if not enabled:
        _add(
            findings,
            "info",
            "no CORS headers observed",
            "No Access-Control-Allow-Origin on baseline or probes",
            "No action needed unless cross-origin browser access is intended.",
        )

    summary = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        summary[finding["severity"]] = summary.get(finding["severity"], 0) + 1

    return {
        "url": url,
        "host": host,
        "cors_enabled": enabled,
        "probes": probes,
        "findings": findings,
        "summary": {"total": len(findings), **summary},
        "response_time_seconds": round(time.time() - start, 4),
    }
