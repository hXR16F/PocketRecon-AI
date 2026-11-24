"""Third-party resource and Subresource Integrity inventory.

Fetches one HTML page, lists every external resource it references and reports
which ones are third-party, which honour Subresource Integrity and which would
downgrade an HTTPS page to HTTP. Subresources are not fetched.
"""

import re
import time
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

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
MAX_RESOURCES = 200
MAX_REDIRECTS = 5
MAX_BODY = 5_000_000

RESOURCE_ATTRS = {
    "script": ("src",),
    "link": ("href",),
    "img": ("src",),
    "iframe": ("src",),
    "source": ("src",),
    "video": ("src", "poster"),
    "audio": ("src",),
    "embed": ("src",),
    "object": ("data",),
    "form": ("action",),
}
LINK_RELS = {
    "stylesheet", "preload", "modulepreload", "prefetch",
    "preconnect", "dns-prefetch", "icon", "manifest", "apple-touch-icon",
}
SENSITIVE_PARAMS = re.compile(
    r"(token|key|secret|sig|signature|auth|password|passwd|apikey|api_key)$",
    re.IGNORECASE,
)
SRI_PATTERN = re.compile(r"^sha(256|384|512)-[A-Za-z0-9+/]+=*$")

# Common two-label public suffixes used by the registrable-domain heuristic.
MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "com.br", "com.cn", "com.tr", "co.in", "co.za",
    "com.mx", "com.sg", "com.hk", "com.tw",
}


def _registrable(host):
    host = (host or "").lower().rstrip(".")
    labels = host.split(".")

    if len(labels) <= 2:
        return host

    suffix = ".".join(labels[-2:])

    if suffix in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])

    return suffix


def _redact(url):
    parsed = urlsplit(url)

    if not parsed.query:
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))

    pairs = [
        (key, "***" if SENSITIVE_PARAMS.search(key) else value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
    ]

    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(pairs), ""))


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.resources = []
        self.inline_scripts = 0
        self.base = None

    def handle_starttag(self, tag, attrs):
        attributes = {name.lower(): (value or "") for name, value in attrs}

        if tag == "base" and not self.base:
            self.base = attributes.get("href") or None
            return

        if tag == "script" and not attributes.get("src"):
            self.inline_scripts += 1
            return

        wanted = RESOURCE_ATTRS.get(tag)

        if not wanted:
            return

        for attribute in wanted:
            value = attributes.get(attribute, "").strip()

            if not value:
                continue

            rel = attributes.get("rel", "").lower().split()

            if tag == "link" and not (set(rel) & LINK_RELS):
                continue

            self.resources.append({
                "tag": tag,
                "attribute": attribute,
                "value": value,
                "rel": rel,
                "integrity": attributes.get("integrity", "").strip() or None,
                "crossorigin": attributes.get("crossorigin", "").strip() or None,
                "nonce": attributes.get("nonce", "").strip() or None,
            })


def _is_skippable(value):
    lowered = value.lower()
    return (
        not value
        or value.startswith("#")
        or lowered.startswith(("data:", "javascript:", "mailto:", "tel:", "blob:", "about:"))
    )


def _fetch_page(url, timeout):
    """Fetch the page manually so redirects cannot leave the allowlist."""

    current = url
    response = None

    for _ in range(MAX_REDIRECTS + 1):
        response = requests.get(
            current,
            timeout=timeout,
            allow_redirects=False,
            headers={"User-Agent": UA, "Accept": "text/html,*/*"},
        )

        if not (response.is_redirect or response.is_permanent_redirect):
            return response, None

        location = response.headers.get("Location")

        if not location:
            return response, None

        next_url = requests.compat.urljoin(current, location)

        if not is_allowed(next_url):
            return response, next_url

        current = next_url

    return response, None


def thirdparty_inventory(url: str, max_resources: int = MAX_RESOURCES, timeout: int = TIMEOUT) -> dict:
    """Inventory external resources referenced by a single page."""

    start = time.time()
    parsed_url = urlsplit(url)

    if parsed_url.scheme not in ("http", "https") or not parsed_url.hostname:
        return {"url": url, "error": "url must be an absolute http(s) URL"}

    try:
        response, blocked = _fetch_page(url, timeout)
    except Exception as exc:
        return {"url": url, "error": str(exc)}

    if blocked:
        return {
            "url": url,
            "error": f"redirect to {blocked} is outside the configured scope",
            "redirect_blocked": blocked,
        }

    body = response.content[:MAX_BODY]
    try:
        html = body.decode(response.encoding or "utf-8", "replace")
    except Exception:
        html = body.decode("utf-8", "replace")

    collector = _Collector()

    try:
        collector.feed(html)
    except Exception as exc:
        return {"url": url, "error": f"HTML parse failed: {exc}"}

    base_url = urljoin(response.url, collector.base) if collector.base else response.url
    page_host = parsed_url.hostname
    page_site = _registrable(page_host)
    page_https = parsed_url.scheme == "https"

    resources = []
    hosts = {}
    findings = []
    mixed_content = []
    missing_sri = []
    invalid_sri = []

    for item in collector.resources[:max_resources]:
        absolute = urljoin(base_url, item["value"])

        if _is_skippable(absolute):
            continue

        parsed = urlsplit(absolute)

        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue

        host = parsed.hostname.lower()
        first_party = host == page_host or _registrable(host) == page_site
        rel = " ".join(item["rel"])
        kind = item["tag"]

        if kind == "link" and "stylesheet" in item["rel"]:
            kind = "stylesheet"
        elif kind == "link" and item["rel"]:
            kind = rel

        entry = {
            "tag": item["tag"],
            "kind": kind,
            "url": _redact(absolute),
            "host": host,
            "first_party": first_party,
            "integrity": item["integrity"],
            "crossorigin": item["crossorigin"],
        }
        resources.append(entry)

        host_entry = hosts.setdefault(host, {
            "host": host,
            "first_party": first_party,
            "count": 0,
            "kinds": set(),
        })
        host_entry["count"] += 1
        host_entry["kinds"].add(kind)

        if page_https and parsed.scheme == "http":
            mixed_content.append(entry["url"])

        if item["tag"] == "script" or kind == "stylesheet":
            integrity = item["integrity"]

            if not integrity:
                missing_sri.append({"url": entry["url"], "kind": kind, "first_party": first_party})
            else:
                parts = integrity.split()

                if not all(SRI_PATTERN.match(part) for part in parts):
                    invalid_sri.append({"url": entry["url"], "integrity": integrity})

    if mixed_content:
        findings.append({
            "severity": "high",
            "issue": "HTTPS page loads plaintext HTTP resources",
            "evidence": mixed_content[:10],
            "recommendation": "Serve every resource over HTTPS.",
        })

    third_party_scripts = [
        item for item in missing_sri
        if item["kind"] == "script" and not item["first_party"]
    ]

    if third_party_scripts:
        findings.append({
            "severity": "medium",
            "issue": "third-party scripts without Subresource Integrity",
            "evidence": [item["url"] for item in third_party_scripts[:10]],
            "recommendation": "Add integrity and crossorigin attributes, or self-host the script.",
        })

    first_party_scripts = [
        item for item in missing_sri if item["kind"] == "script" and item["first_party"]
    ]

    if first_party_scripts:
        findings.append({
            "severity": "low",
            "issue": "scripts without Subresource Integrity",
            "evidence": [item["url"] for item in first_party_scripts[:10]],
            "recommendation": "Add integrity hashes to versioned script URLs.",
        })

    third_party_styles = [
        item for item in missing_sri
        if item["kind"] == "stylesheet" and not item["first_party"]
    ]

    if third_party_styles:
        findings.append({
            "severity": "low",
            "issue": "third-party stylesheets without Subresource Integrity",
            "evidence": [item["url"] for item in third_party_styles[:10]],
            "recommendation": "Add integrity hashes to external stylesheets.",
        })

    if invalid_sri:
        findings.append({
            "severity": "low",
            "issue": "malformed Subresource Integrity value",
            "evidence": invalid_sri[:10],
            "recommendation": "Use sha256-, sha384- or sha512- followed by a base64 digest.",
        })

    if collector.inline_scripts:
        findings.append({
            "severity": "info",
            "issue": "inline scripts present",
            "evidence": f"{collector.inline_scripts} inline script tags",
            "recommendation": "Prefer external scripts or a nonce-based CSP.",
        })

    third_party_hosts = sorted(
        host for host, data in hosts.items() if not data["first_party"]
    )

    if len(third_party_hosts) >= 10:
        findings.append({
            "severity": "info",
            "issue": "large number of third-party hosts",
            "evidence": third_party_hosts[:20],
            "recommendation": "Review each host and remove those that are no longer needed.",
        })

    summary = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        summary[finding["severity"]] = summary.get(finding["severity"], 0) + 1

    return {
        "url": url,
        "final_url": response.url,
        "status_code": response.status_code,
        "counts": {
            "total": len(resources),
            "first_party": sum(1 for item in resources if item["first_party"]),
            "third_party": sum(1 for item in resources if not item["first_party"]),
            "scripts": sum(1 for item in resources if item["tag"] == "script"),
            "stylesheets": sum(1 for item in resources if item["kind"] == "stylesheet"),
            "images": sum(1 for item in resources if item["tag"] == "img"),
            "frames": sum(1 for item in resources if item["tag"] == "iframe"),
            "inline_scripts": collector.inline_scripts,
        },
        "hosts": sorted(
            [{**data, "kinds": sorted(data["kinds"])} for data in hosts.values()],
            key=lambda item: (-item["count"], item["host"]),
        ),
        "resources": resources,
        "findings": findings,
        "summary": {"total": len(findings), **summary},
        "truncated": len(collector.resources) > max_resources,
        "response_time_seconds": round(time.time() - start, 4),
    }
