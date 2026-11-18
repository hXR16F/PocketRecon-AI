"""RFC 9116 ``security.txt`` discovery and validation.

Fetches ``/.well-known/security.txt`` (then the legacy ``/security.txt``) from
the target origin, parses the published fields and flags missing, expired or
unsafe values. Redirects are followed only while they stay on the same host, so
the request cannot be bounced to another domain.
"""

import time
from datetime import datetime, timezone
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
MAX_BODY = 100_000
MAX_REDIRECTS = 3
FIELDS = (
    "contact",
    "expires",
    "encryption",
    "acknowledgments",
    "preferred-languages",
    "canonical",
    "policy",
    "hiring",
    "csaf",
)
SAFE_CONTACT_SCHEMES = ("mailto:", "https:", "tel:")


def _finding(findings, severity, issue, evidence=None, recommendation=None):
    findings.append({
        "severity": severity,
        "issue": issue,
        "evidence": evidence,
        "recommendation": recommendation,
    })


def _origin(url):
    parsed = urlparse(url if "://" in url else "https://" + url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("url must be an absolute http(s) URL or a hostname")

    host = parsed.hostname
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{host}{port}", parsed.hostname


def _fetch(session, url, host, timeout):
    """Follow same-host redirects and return the final hop or an error."""

    current = url
    hops = []

    for _ in range(MAX_REDIRECTS + 1):
        response = session.get(current, timeout=timeout, allow_redirects=False)
        hop = {
            "url": current,
            "status_code": response.status_code,
            "content_type": (response.headers.get("Content-Type") or "").lower(),
        }
        hops.append(hop)

        if response.is_redirect or response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("Location")

            if not location:
                break

            next_url = requests.compat.urljoin(current, location)

            if urlparse(next_url).hostname != host:
                hop["blocked_redirect"] = next_url
                break

            current = next_url
            continue

        body = response.content[:MAX_BODY]
        try:
            text = body.decode("utf-8", "replace")
        except Exception:
            text = body.decode("latin-1", "replace")

        return {**hop, "text": text, "hops": hops, "truncated": len(response.content) > MAX_BODY}

    return {"url": current, "hops": hops, "error": "no final response", "status_code": None}


def _parse(text):
    fields = {}
    contacts = []

    for raw in text.splitlines():
        line = raw.strip()

        if not line or line.startswith("#"):
            continue

        if ":" not in line:
            continue

        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()

        if key not in FIELDS or not value:
            continue

        fields.setdefault(key, []).append(value)

        if key == "contact":
            contacts.append(value)

    return fields, contacts


def _parse_expiry(value):
    candidate = value.strip()

    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed


def _analyse(text, content_type, findings):
    fields, contacts = _parse(text)

    if not contacts:
        _finding(
            findings, "high", "security.txt has no Contact field",
            None, "Add at least one Contact: mailto: or https: URI.",
        )

    for contact in contacts:
        lowered = contact.lower()

        if not lowered.startswith(SAFE_CONTACT_SCHEMES):
            _finding(
                findings, "low", "Contact uses an unusual URI scheme",
                contact, "Prefer mailto:, https: or tel:.",
            )
        elif lowered.startswith("http:"):
            _finding(
                findings, "medium", "Contact uses plaintext HTTP",
                contact, "Use https: or mailto:.",
            )

    expires_values = fields.get("expires") or []

    if not expires_values:
        _finding(
            findings, "medium", "security.txt has no Expires field",
            None, "Add Expires: with an ISO 8601 UTC timestamp.",
        )
    else:
        expiry = _parse_expiry(expires_values[0])

        if expiry is None:
            _finding(
                findings, "medium", "Expires is not a valid ISO 8601 timestamp",
                expires_values[0], "Use a value such as 2026-12-31T23:59:59Z.",
            )
        else:
            remaining = (expiry - datetime.now(timezone.utc)).total_seconds()

            if remaining <= 0:
                _finding(
                    findings, "high", "security.txt has expired",
                    expires_values[0], "Publish an updated security.txt.",
                )
            elif remaining > 366 * 24 * 60 * 60:
                _finding(
                    findings, "low", "Expires is more than a year away",
                    expires_values[0], "RFC 9116 recommends refreshing at least yearly.",
                )

    canonical = (fields.get("canonical") or [""])[0]

    if canonical:
        parsed = urlparse(canonical)

        if parsed.scheme != "https":
            _finding(
                findings, "low", "Canonical is not HTTPS",
                canonical, "Publish Canonical over HTTPS.",
            )

    if "text/html" in content_type:
        _finding(
            findings, "medium", "security.txt was served as HTML",
            content_type, "Serve text/plain so parsers read the file.",
        )

    if "-----BEGIN PGP SIGNED MESSAGE-----" not in text:
        _finding(
            findings, "info", "security.txt is not PGP-signed",
            None, "Sign the file if authenticity matters to researchers.",
        )

    return fields, contacts


def security_txt(url: str, timeout: int = TIMEOUT) -> dict:
    """Discover and validate the security.txt published by ``url``."""

    start = time.time()

    try:
        origin, host = _origin(url)
    except ValueError as exc:
        return {"url": url, "error": str(exc)}

    session = requests.Session()
    session.headers.update({"User-Agent": UA, "Accept": "text/plain,*/*"})

    candidates = [origin + "/.well-known/security.txt", origin + "/security.txt"]
    attempts = []
    found = None

    for candidate in candidates:
        try:
            result = _fetch(session, candidate, host, timeout)
        except Exception as exc:
            attempts.append({"url": candidate, "error": str(exc)})
            continue

        attempts.append({
            "url": candidate,
            "status_code": result.get("status_code"),
            "hops": result.get("hops"),
            "error": result.get("error"),
        })

        if result.get("status_code") == 200 and result.get("text"):
            found = {**result, "candidate": candidate}
            break

    if not found:
        return {
            "url": url,
            "origin": origin,
            "found": False,
            "attempts": attempts,
            "findings": [{
                "severity": "medium",
                "issue": "no security.txt published",
                "evidence": ", ".join(candidates),
                "recommendation": "Publish /.well-known/security.txt per RFC 9116.",
            }],
            "summary": {"total": 1, "high": 0, "medium": 1, "low": 0, "info": 0},
            "response_time_seconds": round(time.time() - start, 4),
        }

    findings = []
    fields, contacts = _analyse(found["text"], found.get("content_type") or "", findings)

    summary = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        summary[finding["severity"]] = summary.get(finding["severity"], 0) + 1

    return {
        "url": url,
        "origin": origin,
        "found": True,
        "source_url": found["url"],
        "status_code": found.get("status_code"),
        "content_type": found.get("content_type"),
        "truncated": found.get("truncated", False),
        "fields": fields,
        "contacts": contacts,
        "attempts": attempts,
        "findings": findings,
        "summary": {"total": len(findings), **summary},
        "response_time_seconds": round(time.time() - start, 4),
    }
