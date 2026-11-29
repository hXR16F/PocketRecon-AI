import json
from urllib.parse import quote

import requests

from tools import random_user_agent

RDAP_URL = "https://rdap.org/domain/{}"
MAX_RAW = 200_000
FAILURE_MARKERS = (
    "socket not responding",
    "getaddrinfo failed",
    "connection refused",
    "connection reset",
    "timed out",
)


def _json_safe(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value

    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}

    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]

    return str(value)


def _legacy_lookup(domain):
    """Query port 43 through python-whois. Returns ``(result, error)``."""

    try:
        import whois as whois_library
    except Exception as exc:
        return None, f"python-whois is not available: {exc}"

    try:
        record = whois_library.whois(domain)
    except Exception as exc:
        return None, str(exc)

    text = (getattr(record, "text", "") or "").strip()

    if any(marker in text.lower() for marker in FAILURE_MARKERS):
        return None, text

    parsed = {}

    if isinstance(record, dict):
        for key, value in record.items():
            if str(key).startswith("_"):
                continue

            parsed[str(key)] = _json_safe(value)
    else:
        for attribute in dir(record):
            if attribute.startswith("_"):
                continue

            try:
                value = getattr(record, attribute)
            except Exception:
                continue

            if callable(value):
                continue

            parsed[attribute] = _json_safe(value)

    if not parsed or not (parsed.get("domain_name") or text):
        return None, text or "empty WHOIS response"

    if "nameservers" not in parsed:
        nameservers = parsed.get("name_servers")

        if nameservers:
            parsed["nameservers"] = nameservers

    events = {}

    for source, target in (
        ("creation_date", "registration"),
        ("expiration_date", "expiration"),
        ("updated_date", "last changed"),
    ):
        value = parsed.get(source)

        if isinstance(value, list):
            value = value[0] if value else None

        if value:
            events[target] = value

    if events and "events" not in parsed:
        parsed["events"] = events

    parsed["text"] = text
    return {"parsed": parsed, "raw": text}, None


def _vcard_name(entity):
    vcard = entity.get("vcardArray")

    if isinstance(vcard, list) and len(vcard) > 1:
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                return str(item[3])

    return entity.get("handle")


def _entity_name(data, role):
    for entity in data.get("entities", []) or []:
        if role in (entity.get("roles") or []):
            name = _vcard_name(entity)
            if name:
                return name

    return None


def _rdap_lookup(domain):
    """Query RDAP over HTTPS. Returns ``(parsed, raw, error)``."""

    url = RDAP_URL.format(quote(domain, safe=""))

    try:
        response = requests.get(
            url,
            headers={
                "User-Agent": random_user_agent(),
                "Accept": "application/rdap+json, application/json",
            },
            timeout=20,
            allow_redirects=True,
        )
    except Exception as exc:
        return None, None, str(exc)

    if response.status_code != 200:
        return None, None, f"RDAP returned HTTP {response.status_code}"

    try:
        data = response.json()
    except ValueError as exc:
        return None, None, f"RDAP returned invalid JSON: {exc}"

    events = {}

    for event in data.get("events", []) or []:
        action = event.get("eventAction")

        if action:
            events[str(action)] = event.get("eventDate")

    nameservers = sorted(
        str(nameserver["ldhName"]).rstrip(".").lower()
        for nameserver in data.get("nameservers", []) or []
        if nameserver.get("ldhName")
    )

    parsed = {
        "domain_name": data.get("ldhName") or data.get("unicodeName") or domain,
        "handle": data.get("handle"),
        "status": [str(status) for status in data.get("status", []) or []],
        "registrar": _entity_name(data, "registrar"),
        "registrant": _entity_name(data, "registrant"),
        "nameservers": nameservers,
        "events": events,
        "dnssec": (data.get("secureDNS") or {}).get("delegationSigned"),
        "rdap_server": response.url,
    }

    return parsed, response.text[:MAX_RAW], None


def whois_lookup(domain: str) -> dict:
    """Look up registration data, falling back to RDAP when port 43 fails."""

    domain = (domain or "").strip().rstrip(".").lower()

    if not domain or "/" in domain or any(ch.isspace() for ch in domain):
        return {"domain": domain, "error": "domain must be a bare hostname"}

    legacy, legacy_error = _legacy_lookup(domain)

    if legacy:
        return {
            "domain": domain,
            "source": "whois",
            "output": json.dumps(legacy["parsed"], indent=2, default=str),
            "raw_text": legacy["raw"],
            "parsed": legacy["parsed"],
        }

    parsed, raw, rdap_error = _rdap_lookup(domain)

    if parsed:
        return {
            "domain": domain,
            "source": "rdap",
            "output": json.dumps(parsed, indent=2, default=str),
            "raw_text": raw,
            "parsed": parsed,
            "fallback_reason": legacy_error,
        }

    return {
        "domain": domain,
        "error": f"WHOIS failed: {legacy_error}; RDAP failed: {rdap_error}",
    }
