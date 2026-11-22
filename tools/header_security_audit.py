import time
from urllib.parse import urlparse

import requests

try:
    from latest_user_agents import get_random_user_agent

    UA = get_random_user_agent()
    if not isinstance(UA, str):
        UA = "Mozilla/5.0"
except (ImportError, Exception):
    UA = "Mozilla/5.0"


RECOMMENDATIONS = {
    "strict-transport-security": "Enable HSTS with long max-age and includeSubDomains.",
    "content-security-policy": "Implement a strict Content-Security-Policy.",
    "x-frame-options": "Set X-Frame-Options to DENY or SAMEORIGIN.",
    "x-content-type-options": "Set X-Content-Type-Options to nosniff.",
    "referrer-policy": "Use a strict Referrer-Policy.",
    "permissions-policy": "Restrict browser feature usage via Permissions-Policy.",
}

REQUIRED_HEADERS = {
    "strict-transport-security": "Missing HSTS header",
    "content-security-policy": "Missing CSP header",
    "x-frame-options": "Missing clickjacking protection",
    "x-content-type-options": "Missing MIME sniffing protection",
    "referrer-policy": "Missing referrer policy",
    "permissions-policy": "Missing permissions policy",
}

def add_finding(findings, severity, ftype, issue, header=None, evidence=None, recommendation=None):
    findings.append({
        "severity": severity,
        "type": ftype,
        "header": header,
        "issue": issue,
        "evidence": evidence,
        "recommendation": recommendation,
    })

def analyze_required_headers(headers, findings):
    for header, issue in REQUIRED_HEADERS.items():
        if header not in headers:
            add_finding(
                findings,
                "medium",
                "missing_header",
                issue,
                header=header,
                recommendation=RECOMMENDATIONS.get(header),
            )

def analyze_hsts(headers, findings):
    hsts = headers.get("strict-transport-security")
    if not hsts:
        return
    low = hsts.lower()
    if "max-age=0" in low:
        add_finding(
            findings,
            "high",
            "weak_hsts",
            "HSTS disabled (max-age=0)",
            header="strict-transport-security",
            evidence=hsts,
            recommendation="Use a positive max-age (e.g. >= 31536000).",
        )
    if "includesubdomains" not in low:
        add_finding(
            findings,
            "low",
            "weak_hsts",
            "HSTS missing includeSubDomains",
            header="strict-transport-security",
            evidence=hsts,
            recommendation="Add includeSubDomains directive.",
        )

def _parse_csp(value):
    directives = {}

    for part in value.split(";"):
        tokens = part.strip().split()

        if not tokens:
            continue

        directives[tokens[0].lower()] = [token.lower() for token in tokens[1:]]

    return directives


def analyze_csp(headers, findings):
    csp = headers.get("content-security-policy")
    report_only = headers.get("content-security-policy-report-only")

    if report_only and not csp:
        add_finding(
            findings,
            "low",
            "weak_csp",
            "CSP is report-only and does not block anything",
            header="content-security-policy-report-only",
            evidence=report_only,
            recommendation="Enforce the policy once the reports are clean.",
        )
        return

    if not csp:
        return

    directives = _parse_csp(csp)
    default_src = directives.get("default-src", [])
    script_src = directives.get("script-src", default_src)
    object_src = directives.get("object-src", default_src)

    if "default-src" not in directives:
        add_finding(
            findings,
            "medium",
            "weak_csp",
            "CSP has no default-src fallback",
            header="content-security-policy",
            evidence=csp,
            recommendation="Add default-src 'self' as the fallback policy.",
        )

    has_nonce_or_hash = any(
        source.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
        for source in script_src
    )

    if "'unsafe-inline'" in script_src:
        add_finding(
            findings,
            "info" if has_nonce_or_hash else "high",
            "weak_csp",
            "'unsafe-inline' is ignored because a nonce or hash is present"
            if has_nonce_or_hash
            else "'unsafe-inline' allows injected inline script",
            header="content-security-policy",
            evidence=csp,
            recommendation="Use nonces or hashes and drop 'unsafe-inline'.",
        )

    if "'unsafe-eval'" in script_src:
        add_finding(
            findings,
            "high",
            "weak_csp",
            "'unsafe-eval' allows string-to-code execution",
            header="content-security-policy",
            evidence=csp,
            recommendation="Remove 'unsafe-eval' and refactor the code that needs it.",
        )

    if "*" in script_src or "*" in default_src:
        add_finding(
            findings,
            "high",
            "weak_csp",
            "wildcard source allows every host",
            header="content-security-policy",
            evidence=csp,
            recommendation="Replace * with an explicit allowlist.",
        )

    for scheme in ("http:", "https:"):
        if scheme in script_src:
            add_finding(
                findings,
                "medium",
                "weak_csp",
                f"scheme-only source {scheme} allows every host using that scheme",
                header="content-security-policy",
                evidence=csp,
                recommendation="Replace the scheme source with explicit hosts.",
            )

    if "data:" in script_src:
        add_finding(
            findings,
            "high",
            "weak_csp",
            "data: scripts are allowed",
            header="content-security-policy",
            evidence=csp,
            recommendation="Remove data: from script-src.",
        )

    if object_src != ["'none'"]:
        add_finding(
            findings,
            "medium",
            "weak_csp",
            "object-src is not 'none'",
            header="content-security-policy",
            evidence=csp,
            recommendation="Set object-src 'none' to block legacy plugin content.",
        )

    if "base-uri" not in directives:
        add_finding(
            findings,
            "low",
            "weak_csp",
            "CSP has no base-uri directive",
            header="content-security-policy",
            evidence=csp,
            recommendation="Add base-uri 'none' or 'self'.",
        )

    if "frame-ancestors" not in directives:
        add_finding(
            findings,
            "low",
            "weak_csp",
            "CSP has no frame-ancestors directive",
            header="content-security-policy",
            evidence=csp,
            recommendation="Add frame-ancestors 'none' or 'self'.",
        )

    if "upgrade-insecure-requests" not in directives:
        add_finding(
            findings,
            "low",
            "weak_csp",
            "CSP does not upgrade insecure requests",
            header="content-security-policy",
            evidence=csp,
            recommendation="Add upgrade-insecure-requests.",
        )

def analyze_cookies(response, findings):
    cookies = response.cookies
    for cookie in cookies:
        if not cookie.secure:
            add_finding(
                findings,
                "medium",
                "insecure_cookie",
                f"Cookie '{cookie.name}' missing Secure flag",
                header="set-cookie",
                evidence=str(cookie),
                recommendation="Add Secure flag.",
            )
        if cookie._rest.get("HttpOnly") is None:
            add_finding(
                findings,
                "high",
                "insecure_cookie",
                f"Cookie '{cookie.name}' missing HttpOnly flag",
                header="set-cookie",
                evidence=str(cookie),
                recommendation="Add HttpOnly flag.",
            )

def analyze_cors(headers, findings):
    origin = headers.get("access-control-allow-origin")
    creds = headers.get("access-control-allow-credentials")
    if origin == "*" and creds == "true":
        add_finding(
            findings,
            "high",
            "dangerous_cors",
            "Wildcard CORS with credentials enabled",
            header="access-control-allow-origin",
            evidence=f"{origin} + credentials=true",
            recommendation="Restrict allowed origins.",
        )

def analyze_disclosure(headers, findings):
    if "server" in headers:
        add_finding(
            findings,
            "low",
            "server_disclosure",
            "Server header exposed",
            header="server",
            evidence=headers["server"],
            recommendation="Hide server header.",
        )
    if "x-powered-by" in headers:
        add_finding(
            findings,
            "low",
            "tech_disclosure",
            "X-Powered-By header exposed",
            header="x-powered-by",
            evidence=headers["x-powered-by"],
            recommendation="Remove X-Powered-By header.",
        )

def analyze_header_values(headers, findings):
    xcto = headers.get("x-content-type-options")
    if xcto and xcto.lower() != "nosniff":
        add_finding(
            findings,
            "medium",
            "invalid_header_value",
            "X-Content-Type-Options should be 'nosniff'",
            header="x-content-type-options",
            evidence=xcto,
        )
    xfo = headers.get("x-frame-options")
    if xfo and xfo.lower() not in ["deny", "sameorigin"]:
        add_finding(
            findings,
            "medium",
            "invalid_header_value",
            "Invalid X-Frame-Options value",
            header="x-frame-options",
            evidence=xfo,
        )

def analyze_https(response, findings):
    final_url = str(response.url).lower()
    if not final_url.startswith("https://"):
        add_finding(
            findings,
            "high",
            "no_https",
            "Final destination is not HTTPS",
            recommendation="Enforce HTTPS redirection.",
        )

def analyze_redirects(response, findings):
    chain = [hop.url for hop in response.history] + [str(response.url)]
    downgrades = []
    http_hops = []
    hosts = set()

    for previous, current in zip(chain, chain[1:]):
        before = urlparse(previous)
        after = urlparse(current)

        if before.hostname:
            hosts.add(before.hostname)
        if after.hostname:
            hosts.add(after.hostname)

        if before.scheme == "https" and after.scheme == "http":
            downgrades.append({"from": previous, "to": current})

        if before.scheme == "http":
            http_hops.append(previous)

    analysis = {
        "chain": chain,
        "count": len(chain) - 1,
        "downgrades": downgrades,
        "http_hops": http_hops,
        "cross_host": len(hosts) > 1,
        "hosts": sorted(hosts),
    }

    if downgrades:
        add_finding(
            findings,
            "high",
            "redirect_downgrade",
            "redirect chain downgrades HTTPS to HTTP",
            evidence=downgrades,
            recommendation="Remove the plaintext hop; redirect only within HTTPS.",
        )

    if http_hops:
        add_finding(
            findings,
            "medium",
            "redirect_http",
            "redirect chain includes a plaintext HTTP hop",
            evidence=http_hops,
            recommendation="Serve every redirect over HTTPS.",
        )

    if analysis["cross_host"]:
        add_finding(
            findings,
            "low",
            "redirect_cross_host",
            "redirect chain leaves the original host",
            evidence=sorted(hosts),
            recommendation="Confirm every redirect destination is intentional and in scope.",
        )

    return analysis


def header_security_audit(url: str, method: str = "GET") -> dict:
    start = time.time()
    findings = []
    try:
        response = requests.request(
            method=method.upper(),
            url=url,
            timeout=10,
            allow_redirects=True,
            headers={"User-Agent": UA},
        )
        headers = {k.lower(): v for k, v in response.headers.items()}
        analyze_https(response, findings)
        analyze_required_headers(headers, findings)
        analyze_hsts(headers, findings)
        analyze_csp(headers, findings)
        analyze_cookies(response, findings)
        analyze_cors(headers, findings)
        analyze_disclosure(headers, findings)
        analyze_header_values(headers, findings)
        redirect_analysis = analyze_redirects(response, findings)
        redirect_chain = redirect_analysis["chain"]
        return {
            "url": url,
            "final_url": response.url,
            "status_code": response.status_code,
            "headers": headers,
            "findings": findings,
            "redirect_chain": redirect_chain,
            "redirect_count": len(response.history),
            "redirect_analysis": redirect_analysis,
            "response_time_seconds": round(time.time() - start, 4),
            "summary": {
                "total": len(findings),
                "high": len([f for f in findings if f["severity"] == "high"]),
                "medium": len([f for f in findings if f["severity"] == "medium"]),
                "low": len([f for f in findings if f["severity"] == "low"]),
            },
        }
    except Exception as e:
        return {
            "url": url,
            "error": str(e),
        }
