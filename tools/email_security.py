"""Read-only email authentication posture check.

Evaluates the public DNS records that decide whether mail from a domain can be
spoofed: SPF, DMARC, DKIM selectors, MTA-STS, TLS-RPT and DNSSEC. It performs
DNS lookups and one HTTPS fetch of the MTA-STS policy; nothing is sent by mail
and no target is modified.
"""

import base64
import re
import time
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import requests

TIMEOUT = 6
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "s1", "k1")
SPF_LOOKUP_LIMIT = 10
SPF_LOOKUP_TERM = re.compile(r"^(include|exists|redirect|a|mx|ptr)([:/=]|$)", re.IGNORECASE)
_RESOLVER = None


def _resolver():
    global _RESOLVER

    if _RESOLVER is None:
        _RESOLVER = dns.resolver.Resolver()
        _RESOLVER.lifetime = TIMEOUT
        _RESOLVER.timeout = 3

    return _RESOLVER


def _resolve(name, rtype):
    try:
        return list(_resolver().resolve(name, rtype, lifetime=TIMEOUT)), None
    except dns.resolver.NXDOMAIN:
        return [], "nxdomain"
    except dns.resolver.NoAnswer:
        return [], "noanswer"
    except dns.resolver.NoNameservers:
        return [], "nonameservers"
    except dns.exception.Timeout:
        return [], "timeout"
    except Exception as exc:
        return [], str(exc)


def _txt(name):
    records, error = _resolve(name, "TXT")
    values = []

    for record in records:
        try:
            values.append(b"".join(record.strings).decode("utf-8", "replace"))
        except AttributeError:
            values.append(str(record).strip('"'))

    return values, error


def _finding(findings, severity, check, issue, evidence=None, recommendation=None):
    findings.append({
        "severity": severity,
        "check": check,
        "issue": issue,
        "evidence": evidence,
        "recommendation": recommendation,
    })


def _spf_record(records):
    return [r for r in records if r.lower().startswith("v=spf1")]


def _analyse_spf(domain, findings):
    records, error = _txt(domain)
    spf_records = _spf_record(records)

    if len(spf_records) > 1:
        _finding(
            findings, "high", "spf", "multiple SPF records",
            f"{len(spf_records)} v=spf1 records", "Publish exactly one SPF record.",
        )

    if not spf_records:
        _finding(
            findings, "high", "spf", "no SPF record",
            error or "no v=spf1 TXT record", "Publish one SPF record with -all.",
        )
        return {"found": False, "record": None, "lookups": 0, "all": None, "error": error}

    record = spf_records[0]
    terms = record.split()[1:]
    lookups = sum(
        1 for term in terms
        if SPF_LOOKUP_TERM.match(term.lstrip("+-~?"))
    )
    all_term = None

    for term in terms:
        if term.lstrip("+-~?").lower() == "all":
            all_term = term

    if lookups > SPF_LOOKUP_LIMIT:
        _finding(
            findings, "high", "spf", "SPF exceeds the 10-DNS-lookup limit",
            f"{lookups} lookup mechanisms", "Flatten includes so the record stays under 10 lookups.",
        )

    if all_term:
        qualifier = all_term[0] if all_term[0] in "+-~?" else "+"
        severity = {"+": "high", "?": "medium", "~": "low", "-": None}.get(qualifier)

        if severity:
            _finding(
                findings, severity, "spf", f"SPF ends with {all_term}",
                record, "End SPF with -all once every legitimate sender is listed.",
            )
    else:
        _finding(
            findings, "medium", "spf", "SPF has no 'all' mechanism",
            record, "Add -all so unlisted senders are rejected.",
        )

    if re.search(r"(^|\s)[+\-~?]?ptr(:|\s|$)", record, re.IGNORECASE):
        _finding(
            findings, "low", "spf", "SPF uses the deprecated ptr mechanism",
            record, "Replace ptr with explicit ip4/ip6 or include mechanisms.",
        )

    return {
        "found": True,
        "record": record,
        "lookups": lookups,
        "all": all_term,
        "error": error,
    }


def _parse_tag_value(record):
    tags = {}

    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()

    return tags


def _analyse_dmarc(domain, findings):
    records, error = _txt(f"_dmarc.{domain}")
    dmarc = [r for r in records if r.upper().startswith("V=DMARC1")]

    if len(dmarc) > 1:
        _finding(
            findings, "high", "dmarc", "multiple DMARC records",
            f"{len(dmarc)} v=DMARC1 records", "Publish exactly one DMARC record.",
        )

    if not dmarc:
        _finding(
            findings, "high", "dmarc", "no DMARC record",
            error or "no v=DMARC1 TXT record at _dmarc",
            "Publish a DMARC record with p=quarantine or p=reject.",
        )
        return {"found": False, "record": None, "policy": None, "tags": {}}

    record = dmarc[0]
    tags = _parse_tag_value(record)
    policy = (tags.get("p") or "").lower()

    severity = {"none": "medium", "quarantine": "low", "reject": None}.get(policy)

    if not policy:
        _finding(
            findings, "high", "dmarc", "DMARC record has no policy",
            record, "Add p=quarantine or p=reject.",
        )
    elif severity:
        _finding(
            findings, severity, "dmarc", f"DMARC policy is p={policy}",
            record, "Move to p=reject after monitoring the reports.",
        )

    try:
        pct = int(tags.get("pct", "100"))
    except ValueError:
        pct = 100

    if pct < 100:
        _finding(
            findings, "low", "dmarc", "DMARC applies to only part of the mail",
            f"pct={pct}", "Raise pct to 100 once the policy is proven safe.",
        )

    if "rua" not in tags:
        _finding(
            findings, "low", "dmarc", "DMARC has no aggregate report address",
            record, "Add rua=mailto:... to receive aggregate reports.",
        )

    sp = (tags.get("sp") or "").lower()

    if policy == "reject" and sp in ("none", "quarantine"):
        _finding(
            findings, "low", "dmarc", "DMARC subdomain policy is weaker than the domain policy",
            f"p={policy}, sp={sp}", "Align sp with p for subdomains.",
        )

    return {"found": True, "record": record, "policy": policy, "tags": tags}


def _analyse_dkim(domain, findings):
    found = []
    checked = []
    usable = []
    revoked = []

    for selector in DKIM_SELECTORS:
        name = f"{selector}._domainkey.{domain}"
        checked.append(selector)
        records, _ = _txt(name)
        values = [r for r in records if r.upper().startswith("V=DKIM1")]

        if not values:
            continue

        tags = _parse_tag_value(values[0])
        key = tags.get("p", "")
        key_bytes = 0

        if key:
            try:
                key_bytes = len(base64.b64decode(key, validate=False))
            except Exception:
                key_bytes = 0

        if not key:
            revoked.append(selector)
            found.append({
                "selector": selector,
                "name": name,
                "key_bytes": 0,
                "revoked": True,
            })
            continue

        if 0 < key_bytes < 162:
            _finding(
                findings, "medium", "dkim", f"DKIM selector '{selector}' looks weaker than 2048-bit",
                f"{key_bytes} DER bytes", "Rotate to a 2048-bit RSA key or an Ed25519 key.",
            )

        usable.append(selector)
        found.append({
            "selector": selector,
            "name": name,
            "key_bytes": key_bytes,
            "revoked": False,
        })

    if not usable:
        if revoked:
            _finding(
                findings, "info", "dkim",
                "common DKIM selectors publish an explicitly empty key",
                ", ".join(revoked),
                "No action needed if the empty key is intentional; confirm the live selector separately.",
            )
        else:
            _finding(
                findings, "info", "dkim", "no common DKIM selector was found",
                ", ".join(checked), "Confirm the selector in use; uncommon names are not checked.",
            )

    return {"checked": checked, "found": found}


def _analyse_mta_sts(domain, findings):
    records, error = _txt(f"_mta-sts.{domain}")
    sts = [r for r in records if r.upper().startswith("V=STSV1")]

    if not sts:
        _finding(
            findings, "low", "mta_sts", "no MTA-STS record",
            error or "no v=STSv1 TXT record at _mta-sts",
            "Publish an MTA-STS TXT record and HTTPS policy to prevent downgrade attacks.",
        )
        return {"found": False, "record": None, "policy": None}

    policy_url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    policy = {"url": policy_url}

    try:
        response = requests.get(policy_url, timeout=TIMEOUT, allow_redirects=False)
        policy.update({"status_code": response.status_code, "final_url": response.url})

        if urlparse(response.url).hostname != f"mta-sts.{domain}":
            _finding(
                findings, "medium", "mta_sts", "MTA-STS policy redirected to another host",
                response.url, "Serve the policy directly from mta-sts.<domain>.",
            )

        if response.status_code != 200:
            _finding(
                findings, "medium", "mta_sts", "MTA-STS policy is not reachable",
                f"HTTP {response.status_code}", "Publish the policy at /.well-known/mta-sts.txt.",
            )
        else:
            tags = {}

            for line in response.text.splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    tags[key.strip().lower()] = value.strip()

            mode = (tags.get("mode") or "").lower()
            policy.update({"mode": mode, "max_age": tags.get("max_age"), "mx": tags.get("mx")})

            if mode == "none":
                _finding(
                    findings, "medium", "mta_sts", "MTA-STS mode is none",
                    "mode: none", "Move to mode: testing, then mode: enforce.",
                )
            elif mode == "testing":
                _finding(
                    findings, "low", "mta_sts", "MTA-STS is still in testing mode",
                    "mode: testing", "Move to mode: enforce once delivery is confirmed.",
                )
            elif not mode:
                _finding(
                    findings, "medium", "mta_sts", "MTA-STS policy has no mode",
                    response.text[:200], "Add a mode: enforce|testing|none line.",
                )
    except Exception as exc:
        policy["error"] = str(exc)
        _finding(
            findings, "medium", "mta_sts", "MTA-STS policy could not be fetched",
            str(exc), "Check that the policy is reachable over HTTPS.",
        )

    return {"found": True, "record": sts[0], "policy": policy}


def _analyse_tls_rpt(domain, findings):
    records, _ = _txt(f"_smtp._tls.{domain}")
    tls_rpt = [r for r in records if r.upper().startswith("V=TLSRPTV1")]

    if not tls_rpt:
        _finding(
            findings, "info", "tls_rpt", "no TLS-RPT record",
            "no v=TLSRPTv1 TXT record at _smtp._tls",
            "Add TLS-RPT to receive reports about failed TLS delivery.",
        )

    return {"found": bool(tls_rpt), "record": tls_rpt[0] if tls_rpt else None}


def _analyse_dnssec(domain, findings):
    records, error = _resolve(domain, "DS")

    if not records:
        _finding(
            findings, "low", "dnssec", "domain is not DNSSEC-signed",
            error or "no DS record", "Sign the zone and publish a DS record at the parent.",
        )

    return {"signed": bool(records), "ds_count": len(records)}


def email_security(domain: str) -> dict:
    """Return the email authentication posture for ``domain``."""

    domain = domain.strip().rstrip(".").lower()
    start = time.time()

    if not domain or any(ch.isspace() for ch in domain) or "://" in domain:
        return {"domain": domain, "error": "domain must be a bare hostname"}

    findings = []
    mx, mx_error = _resolve(domain, "MX")
    mx_hosts = []
    null_mx = False

    for record in mx:
        exchange = str(record.exchange).rstrip(".")

        if exchange in ("", "."):
            null_mx = True
        else:
            mx_hosts.append(exchange)

    mx_hosts = sorted(set(mx_hosts))

    if null_mx:
        _finding(
            findings, "info", "mx", "domain publishes a null MX (it does not accept mail)",
            "0 .", "No action needed; the domain is explicitly non-mail.",
        )
    elif not mx_hosts:
        _finding(
            findings, "info", "mx", "domain has no MX records",
            mx_error or "no MX", "Expected for a domain that does not receive mail.",
        )

    spf = _analyse_spf(domain, findings)
    dmarc = _analyse_dmarc(domain, findings)
    dkim = _analyse_dkim(domain, findings)
    mta_sts = _analyse_mta_sts(domain, findings)
    tls_rpt = _analyse_tls_rpt(domain, findings)
    dnssec = _analyse_dnssec(domain, findings)

    summary = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        summary[finding["severity"]] = summary.get(finding["severity"], 0) + 1

    return {
        "domain": domain,
        "mx": mx_hosts,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim,
        "mta_sts": mta_sts,
        "tls_rpt": tls_rpt,
        "dnssec": dnssec,
        "findings": findings,
        "summary": {"total": len(findings), **summary},
        "response_time_seconds": round(time.time() - start, 4),
    }
