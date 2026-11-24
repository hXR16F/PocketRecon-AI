"""Read-only Set-Cookie auditor.

Fetches a URL once (following redirects) and evaluates every ``Set-Cookie``
header received on every hop. Cookie values are never returned: only metadata
and the value length are reported so credentials cannot leak into logs or the
model context.
"""

import re
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie
from urllib.parse import urlparse

import requests

from tools.scope import is_allowed

try:
    from latest_user_agents import get_random_user_agent

    UA = get_random_user_agent()
    if not isinstance(UA, str):
        UA = "Mozilla/5.0"
except Exception:
    UA = "Mozilla/5.0"

TIMEOUT = 10
MAX_REDIRECTS = 5
MAX_AGE_CHROMIUM_CAP = 400 * 24 * 60 * 60
SESSION_NAME = re.compile(r"(sess|auth|token|jwt|login|remember|sid)", re.IGNORECASE)
CSRF_NAME = re.compile(r"(csrf|xsrf)", re.IGNORECASE)


def _fetch(url, timeout):
    """Fetch every hop manually so redirects cannot leave the allowlist."""

    hops = []
    blocked = None
    current = url

    for _ in range(MAX_REDIRECTS + 1):
        response = requests.get(
            current,
            timeout=timeout,
            allow_redirects=False,
            headers={"User-Agent": UA, "Accept": "text/html,*/*"},
        )
        hops.append(response)

        if not (response.is_redirect or response.is_permanent_redirect):
            break

        location = response.headers.get("Location")

        if not location:
            break

        next_url = requests.compat.urljoin(current, location)

        if not is_allowed(next_url):
            blocked = next_url
            break

        current = next_url

    return hops, blocked


def _severity_finding(severity, issue, recommendation, evidence=None):
    return {
        "severity": severity,
        "issue": issue,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def _raw_set_cookie_headers(response):
    """Return one string per Set-Cookie header, without comma-joining them."""

    raw = getattr(response, "raw", None)
    raw_headers = getattr(raw, "headers", None)

    if raw_headers is not None:
        for name in ("getlist", "get_all"):
            getter = getattr(raw_headers, name, None)
            if getter is None:
                continue
            try:
                values = getter("Set-Cookie")
            except TypeError:
                continue
            if values:
                return list(values)

    combined = response.headers.get("Set-Cookie")
    return [combined] if combined else []


def _parse_expiry(value):
    if not value:
        return None

    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None

    if parsed is None:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed


def _classify_name(name):
    if SESSION_NAME.search(name):
        return "session"
    if CSRF_NAME.search(name):
        return "csrf"
    return "generic"


def _audit_cookie(morsel, source_url, is_https):
    name = morsel.key
    rest = getattr(morsel, "_rest", {}) or {}

    secure = bool(morsel.get("secure")) or "secure" in rest
    httponly = bool(morsel.get("httponly")) or "httponly" in rest
    partitioned = "partitioned" in rest or bool(morsel.get("partitioned"))
    samesite = (morsel.get("samesite") or "").strip().lower() or None
    domain = (morsel.get("domain") or "").strip() or None
    path = (morsel.get("path") or "").strip() or "/"
    max_age_raw = (morsel.get("max-age") or "").strip()
    expires_raw = (morsel.get("expires") or "").strip()

    max_age = None
    if max_age_raw:
        try:
            max_age = int(max_age_raw)
        except ValueError:
            max_age = None

    expires = _parse_expiry(expires_raw)
    is_session_cookie = max_age is None and expires is None
    findings = []
    kind = _classify_name(name)

    if name.startswith("__Host-"):
        if not secure:
            findings.append(_severity_finding(
                "high", "__Host- cookie without Secure",
                "Add the Secure attribute.",
            ))
        if domain:
            findings.append(_severity_finding(
                "high", "__Host- cookie sets a Domain attribute",
                "Remove Domain so the cookie is host-locked.",
            ))
        if path != "/":
            findings.append(_severity_finding(
                "high", "__Host- cookie without Path=/",
                "Set Path=/ as required by the prefix.",
            ))

    if name.startswith("__Secure-") and not secure:
        findings.append(_severity_finding(
            "high", "__Secure- cookie without Secure",
            "Add the Secure attribute.",
        ))

    if not secure:
        findings.append(_severity_finding(
            "high" if kind == "session" else "medium",
            "cookie is sent without Secure",
            "Add the Secure attribute so the cookie is only sent over HTTPS.",
        ))

    if not httponly and kind != "csrf":
        findings.append(_severity_finding(
            "high" if kind == "session" else "medium",
            "cookie is readable from JavaScript (no HttpOnly)",
            "Add HttpOnly unless the front end genuinely needs to read it.",
        ))

    if samesite is None:
        findings.append(_severity_finding(
            "medium" if kind == "session" else "low",
            "cookie has no explicit SameSite attribute",
            "Set SameSite=Lax or SameSite=Strict explicitly.",
        ))
    elif samesite == "none" and not secure:
        findings.append(_severity_finding(
            "high", "SameSite=None without Secure is rejected by browsers",
            "Add Secure or use SameSite=Lax.",
        ))

    if domain:
        bare = domain.lstrip(".").lower()
        host = (urlparse(source_url).hostname or "").lower()

        if "." not in bare:
            findings.append(_severity_finding(
                "high", "cookie Domain is a bare top-level label",
                "Remove Domain or scope it to the exact site.",
            ))
        elif host and not (host == bare or host.endswith("." + bare)):
            findings.append(_severity_finding(
                "high", "cookie Domain does not cover the responding host",
                "Use a Domain that is a suffix of the host, or omit Domain.",
            ))
        elif host.count(".") - bare.count(".") >= 1:
            findings.append(_severity_finding(
                "low", "cookie is shared with parent-domain siblings",
                "Omit Domain if the cookie only needs the current host.",
            ))

    if not is_https:
        findings.append(_severity_finding(
            "medium", "cookie received over plaintext HTTP",
            "Serve the site over HTTPS.",
        ))

    if max_age is not None and max_age > MAX_AGE_CHROMIUM_CAP:
        findings.append(_severity_finding(
            "low", "cookie lifetime exceeds 400 days (browser cap)",
            "Shorten Max-Age; Chromium clamps it to 400 days.",
        ))

    if expires is not None:
        remaining = (expires - datetime.now(timezone.utc)).total_seconds()
        if remaining <= 0:
            findings.append(_severity_finding(
                "info", "cookie is already expired (deletion)",
                "No action needed if the intent was to clear the cookie.",
            ))

    return {
        "name": name,
        "source_url": source_url,
        "kind": kind,
        "secure": secure,
        "httponly": httponly,
        "samesite": samesite,
        "domain": domain,
        "path": path,
        "partitioned": partitioned,
        "session": is_session_cookie,
        "max_age": max_age,
        "expires": expires.isoformat() if expires else None,
        "value_length": len(morsel.value or ""),
        "findings": findings,
    }


def cookie_audit(url: str, timeout: int = TIMEOUT) -> dict:
    """Audit every cookie set by ``url`` and its redirect chain."""

    start = time.time()

    try:
        hops, blocked = _fetch(url, timeout)
    except Exception as exc:
        return {"url": url, "error": str(exc)}

    response = hops[-1]
    cookies = []
    seen_headers = 0

    for hop in hops:
        for header in _raw_set_cookie_headers(hop):
            seen_headers += 1
            parsed = SimpleCookie()

            try:
                parsed.load(header)
            except Exception:
                continue

            is_https = (urlparse(hop.url).scheme or "").lower() == "https"

            for morsel in parsed.values():
                cookies.append(_audit_cookie(morsel, hop.url, is_https))

    findings = []
    for cookie in cookies:
        for finding in cookie["findings"]:
            findings.append({**finding, "cookie": cookie["name"]})

    summary = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        summary[finding["severity"]] = summary.get(finding["severity"], 0) + 1

    return {
        "url": url,
        "final_url": response.url,
        "status_code": response.status_code,
        "set_cookie_headers": seen_headers,
        "cookie_count": len(cookies),
        "redirect_count": len(hops) - 1,
        "redirect_blocked": blocked,
        "cookies": cookies,
        "findings": findings,
        "summary": {"total": len(findings), **summary},
        "response_time_seconds": round(time.time() - start, 4),
    }
