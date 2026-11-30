import os
import sys
import time
import shutil
import logging
import argparse
import traceback
from typing import Any, Dict

from flask import Flask, request, jsonify

from tools.scope import ScopeError, check_scope, extract_target, list_scope

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stderr)
    ]
)

logger = logging.getLogger(__name__)

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 5005
APP_VERSION = "1.1.0"
START_TIME = time.time()

SCOPE_EXEMPT = {
    "/api/health",
    "/api/scope/check",
    "/api/scope/list",
}

TOOL_BINARIES = {
    "curl": ("curl",),
    "ping": ("ping",),
    "traceroute": ("traceroute", "tracert"),
    "netcat": ("ncat", "nc"),
    "nmap": ("nmap",),
    "whatweb": ("whatweb",),
}

app = Flask(__name__)


def tool_availability():
    """Report which external binaries the backend can find."""

    availability = {}

    for name, candidates in TOOL_BINARIES.items():
        path = None

        for candidate in candidates:
            path = shutil.which(candidate)

            if path:
                break

        availability[name] = {
            "available": path is not None,
            "path": path,
        }

    return availability


def success(result):
    """Wrap a tool result, marking internal tool errors as failures.

    Many tools catch their own exceptions and return ``{"error": ...}`` or
    ``{"success": False, ...}``. Those must not look like successful calls to
    the MCP client, so the envelope reports them as failures while keeping the
    original payload under ``result``.
    """

    if isinstance(result, dict):
        error = result.get("error")

        if error:
            return jsonify({
                "success": False,
                "error": str(error),
                "result": result
            }), 200

        if result.get("success") is False:
            return jsonify({
                "success": False,
                "error": str(result.get("error") or "tool reported failure"),
                "result": result
            }), 200

    return jsonify({
        "success": True,
        "result": result
    }), 200


def failure(error, status=500):
    return jsonify({
        "success": False,
        "error": str(error)
    }), status


def require(data: Dict[str, Any], *fields: str):
    """Return the first missing field name, or None."""

    for field in fields:
        if data.get(field) in (None, ""):
            return field

    return None


@app.before_request
def enforce_scope():
    """Reject active tools whose target is outside the operator's allowlist."""

    if not request.path.startswith("/api/") or request.path in SCOPE_EXEMPT:
        return None

    payload = request.get_json(silent=True) or {}
    target = extract_target(payload)

    if not target:
        return None

    try:
        verdict = check_scope(target)
    except ScopeError as exc:
        logger.error("scope configuration error: %s", exc)
        return jsonify({
            "success": False,
            "error": f"invalid scope configuration: {exc}"
        }), 500

    if not verdict["allowed"]:
        return jsonify({
            "success": False,
            "error": verdict["reason"],
            "scope": verdict
        }), 403

    return None


@app.route("/api/health", methods=["GET"])
def api_health():
    try:
        endpoints = sorted(
            rule.rule for rule in app.url_map.iter_rules()
            if rule.rule.startswith("/api/")
        )

        tools = tool_availability()

        return success({
            "status": "ok",
            "version": APP_VERSION,
            "uptime_seconds": round(time.time() - START_TIME, 1),
            "endpoints": endpoints,
            "scope": list_scope(),
            "tools": tools,
            "missing_tools": [
                name for name, item in tools.items()
                if not item["available"]
            ],
        })

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/scope/check", methods=["POST"])
def api_scope_check():
    try:
        data = request.json or {}

        missing = require(data, "target")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        return success(check_scope(data["target"]))

    except ScopeError as e:
        return failure(e, 400)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/scope/list", methods=["GET", "POST"])
def api_scope_list():
    try:
        return success(list_scope())

    except ScopeError as e:
        return failure(e, 400)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/ping", methods=["POST"])
def api_ping():
    try:
        from tools.ping import ping_target

        data = request.json or {}

        missing = require(data, "target")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = ping_target(
            target=data["target"],
            count=data.get("count", 1)
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/nmap", methods=["POST"])
def api_nmap():
    try:
        from tools.nmap import run_nmap

        data = request.json or {}

        missing = require(data, "target")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = run_nmap(
            target=data["target"],
            ports=data.get("ports", ""),
            scan_type=data.get("scan_type", "syn"),
            os_detection=data.get("os_detection", False),
            service_detection=data.get("service_detection", True),
            script_scan=data.get("script_scan", False),
            scripts=data.get("scripts", None),
            script_args=data.get("script_args", None),
            top_ports_count=data.get("top_ports_count", 1000),
            timing=data.get("timing", 3),
            extra_args=data.get("extra_args", None),
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(str(e))


@app.route("/api/netcat", methods=["POST"])
def api_netcat():
    try:
        from tools.netcat import netcat_connect

        data = request.json or {}

        missing = require(data, "target", "port")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = netcat_connect(
            target=data["target"],
            port=data["port"],
            data=data.get("data")
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/traceroute", methods=["POST"])
def api_traceroute():
    try:
        from tools.traceroute import trace_route

        data = request.json or {}

        missing = require(data, "target")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = trace_route(
            target=data["target"]
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/whois", methods=["POST"])
def api_whois():
    try:
        from tools.whois import whois_lookup

        data = request.json or {}

        missing = require(data, "domain")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = whois_lookup(
            domain=data["domain"]
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/curl", methods=["POST"])
def api_curl():
    try:
        from tools.curl import curl_request

        data = request.json or {}

        missing = require(data, "url")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = curl_request(
            url=data["url"],
            method=data.get("method", "GET"),

            data=data.get("data"),
            json_body=data.get("json_body", False),

            headers=data.get("headers"),
            query_params=data.get("query_params"),
            cookies=data.get("cookies"),

            follow_redirects=data.get("follow_redirects", False),
            timeout=data.get("timeout", 30),
            connect_timeout=data.get("connect_timeout", 10),
            verbose=data.get("verbose", False),

            extra_args=data.get("extra_args"),
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/dirbuster", methods=["POST"])
def api_dirbuster():
    try:
        from tools.dirbuster import dirbuster_scan

        data = request.json or {}

        missing = require(data, "target")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = dirbuster_scan(
            target=data["target"]
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/http_request", methods=["POST"])
def api_http_request():
    try:
        from tools.http_client import HttpClient

        data = request.json or {}

        missing = require(data, "method", "url")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        client = HttpClient()

        result = client.request(
            method=data["method"],
            url=data["url"],
            headers=data.get("headers"),
            params=data.get("params"),
            data=data.get("data"),
            json=data.get("json"),
            follow_redirects=data.get("follow_redirects", True),
            max_redirects=data.get("max_redirects", 10)
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/whatweb", methods=["POST"])
def api_whatweb():
    try:
        from tools.whatweb import run_whatweb

        data = request.json or {}

        missing = require(data, "target")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = run_whatweb(
            target=data["target"]
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/dns_enum", methods=["POST"])
def api_dns_enum():
    try:
        from tools.dns_enum import dns_enum

        data = request.json or {}

        missing = require(data, "domain")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = dns_enum(
            data["domain"]
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/header_security_audit", methods=["POST"])
def api_header_security_audit():
    try:
        from tools.header_security_audit import header_security_audit

        data = request.json or {}

        missing = require(data, "url")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = header_security_audit(
            url=data["url"],
            method=data.get("method", "GET"),
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(str(e))


@app.route("/api/cookies", methods=["POST"])
def api_cookies():
    try:
        from tools.cookies import cookie_audit

        data = request.json or {}

        missing = require(data, "url")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = cookie_audit(
            url=data["url"],
            timeout=data.get("timeout", 10),
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/cors", methods=["POST"])
def api_cors():
    try:
        from tools.cors import cors_test

        data = request.json or {}

        missing = require(data, "url")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = cors_test(
            url=data["url"],
            timeout=data.get("timeout", 10),
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/email_security", methods=["POST"])
def api_email_security():
    try:
        from tools.email_security import email_security

        data = request.json or {}

        missing = require(data, "domain")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = email_security(
            domain=data["domain"],
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/security_txt", methods=["POST"])
def api_security_txt():
    try:
        from tools.security_txt import security_txt

        data = request.json or {}

        missing = require(data, "url")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = security_txt(
            url=data["url"],
            timeout=data.get("timeout", 10),
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/thirdparty", methods=["POST"])
def api_thirdparty():
    try:
        from tools.thirdparty import thirdparty_inventory

        data = request.json or {}

        missing = require(data, "url")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = thirdparty_inventory(
            url=data["url"],
            max_resources=data.get("max_resources", 200),
            timeout=data.get("timeout", 10),
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/cve_lookup", methods=["POST"])
def api_cve_lookup():
    try:
        from tools.cve_lookup import cve_lookup

        data = request.json or {}

        missing = require(data, "product")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = cve_lookup(
            product=data["product"],
            version=data.get("version")
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/abuseipdb_checker", methods=["POST"])
def api_abuseipdb_checker():
    try:
        from tools.abuseipdb_checker import abuseipdb_check

        data = request.json or {}

        missing = require(data, "ip")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = abuseipdb_check(
            data["ip"]
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/visit_website", methods=["POST"])
def api_visit_website():
    try:
        from tools.visit_website import visit_website

        data = request.json or {}

        missing = require(data, "url")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = visit_website(
            url=data["url"],
            max_links=data.get("max_links", 50),
            content_limit=data.get("content_limit", 3000),
            timeout=data.get("timeout", 10),
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


@app.route("/api/web_search", methods=["POST"])
def api_web_search():
    try:
        from tools.web_search import web_search

        data = request.json or {}

        missing = require(data, "query")

        if missing:
            return failure(f"Missing required field: {missing}", 400)

        result = web_search(
            query=data["query"],
            limit=data.get("limit", 10),
        )

        return success(result)

    except Exception as e:
        logger.error(traceback.format_exc())
        return failure(e)


def parse_args():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--host",
        type=str,
        default=DEFAULT_HOST
    )

    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT
    )

    parser.add_argument(
        "--scope-file",
        type=str,
        default=None,
        help="Allowlist file; every active tool is limited to its entries."
    )

    return parser.parse_args()


def main():
    args = parse_args()

    if args.scope_file:
        os.environ["POCKETRECON_SCOPE_FILE"] = args.scope_file

    logger.info(
        f"Starting PocketRecon-AI API server on {args.host}:{args.port}"
    )

    scope = list_scope()

    if scope["enforced"]:
        logger.info("Scope enforcement enabled (%s rules from %s)", scope["count"], scope["source"])
    else:
        logger.info("No scope allowlist configured; all targets are allowed")

    missing = [
        name for name, item in tool_availability().items()
        if not item["available"]
    ]

    if missing:
        logger.warning("Missing external tools: %s", ", ".join(missing))

    app.run(
        host=args.host,
        port=args.port,
        debug=False,
        threaded=True
    )


if __name__ == "__main__":
    main()
