import socket

import dns.exception
import dns.resolver


COMMON_SUBDOMAINS = [
    "www",
    "mail",
    "ftp",
    "api",
    "dev",
    "test",
    "staging",
    "admin",
    "portal",
    "vpn",
]

RECORD_TIMEOUT = 5


def _lookup(domain: str, rtype: str):
    """Resolve one record type, returning ``(answers, error)``."""

    resolver = dns.resolver.Resolver()
    resolver.lifetime = RECORD_TIMEOUT
    resolver.timeout = 3

    try:
        return list(resolver.resolve(domain, rtype, lifetime=RECORD_TIMEOUT)), None
    except dns.resolver.NXDOMAIN:
        return [], "nxdomain"
    except dns.resolver.NoAnswer:
        return [], None
    except dns.resolver.NoNameservers:
        return [], "nonameservers"
    except dns.exception.Timeout:
        return [], "timeout"
    except Exception as exc:
        return [], str(exc)


def _record_error(result, rtype, error):
    if error:
        result["errors"][rtype.lower()] = error


def _txt_value(record):
    try:
        return b"".join(record.strings).decode("utf-8", "replace")
    except AttributeError:
        return str(record).strip('"')


def dns_lookup(domain: str) -> dict:
    result = {
        "domain": domain,
        "a": [],
        "aaaa": [],
        "mx": [],
        "ns": [],
        "cname": [],
        "txt": [],
        "caa": [],
        "soa": None,
        "errors": {},
    }

    answers, error = _lookup(domain, "A")
    result["a"] = [str(rdata) for rdata in answers]
    _record_error(result, "A", error)

    answers, error = _lookup(domain, "AAAA")
    result["aaaa"] = [str(rdata) for rdata in answers]
    _record_error(result, "AAAA", error)

    answers, error = _lookup(domain, "MX")
    result["mx"] = sorted({
        str(rdata.exchange).rstrip(".") or "."
        for rdata in answers
    })
    _record_error(result, "MX", error)

    answers, error = _lookup(domain, "NS")
    result["ns"] = sorted(
        (str(rdata.target).rstrip(".") for rdata in answers)
    )
    _record_error(result, "NS", error)

    answers, error = _lookup(domain, "CNAME")
    result["cname"] = sorted({
        str(rdata.target).rstrip(".")
        for rdata in answers
    })
    _record_error(result, "CNAME", error)

    answers, error = _lookup(domain, "TXT")
    result["txt"] = [_txt_value(rdata) for rdata in answers]
    _record_error(result, "TXT", error)

    answers, error = _lookup(domain, "CAA")
    result["caa"] = [
        {
            "flags": rdata.flags,
            "tag": rdata.tag.decode("ascii", "replace"),
            "value": rdata.value.decode("ascii", "replace"),
        }
        for rdata in answers
    ]
    _record_error(result, "CAA", error)

    answers, error = _lookup(domain, "SOA")

    if answers:
        soa = answers[0]
        result["soa"] = {
            "mname": str(soa.mname).rstrip("."),
            "rname": str(soa.rname).rstrip("."),
            "serial": soa.serial,
            "refresh": soa.refresh,
            "retry": soa.retry,
            "expire": soa.expire,
            "minimum": soa.minimum,
        }

    _record_error(result, "SOA", error)

    return result


def reverse_dns(ip: str) -> dict:
    """Reverse DNS lookup."""

    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return {"ip": ip, "hostname": host}
    except Exception as e:
        return {"ip": ip, "error": str(e)}


def dns_enum_subdomains(domain: str) -> dict:
    """Basic subdomain enumeration using common wordlist."""

    records = []

    for sub in COMMON_SUBDOMAINS:
        candidate = f"{sub}.{domain}"

        answers, _ = _lookup(candidate, "A")

        if answers:
            records.append({
                "subdomain": candidate,
                "ips": [str(rdata) for rdata in answers],
            })

    return {
        "domain": domain,
        "subdomains": [record["subdomain"] for record in records],
        "records": records,
        "count": len(records),
    }


def dns_enum(domain: str) -> dict:
    """Full DNS enumeration wrapper."""

    return {
        "lookup": dns_lookup(domain),
        "subdomains": dns_enum_subdomains(domain),
    }
