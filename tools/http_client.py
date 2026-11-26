import ipaddress
import socket
import time
from urllib.parse import urlparse

import requests

from tools import random_user_agent
from tools.scope import check_scope


DEFAULT_TIMEOUT = 8
MAX_RESPONSE_SIZE = 2_000_000  # 2MB
MAX_REDIRECTS = 6
BLOCKED_HOSTS = ("localhost", "localhost.localdomain", "ip6-localhost")


class HttpClient:
    def __init__(
        self,
        allow_private_networks: bool = False,
        max_response_size: int = MAX_RESPONSE_SIZE,
    ):
        self.allow_private_networks = allow_private_networks
        self.max_response_size = max_response_size

    def _validate_url(self, url: str):
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Blocked scheme: {parsed.scheme}")

        host = (parsed.hostname or "").lower().rstrip(".")

        if not host:
            raise ValueError("URL has no host")

        if self.allow_private_networks:
            return True

        if host in BLOCKED_HOSTS or host.endswith(".localhost"):
            raise ValueError(f"Blocked internal host: {host}")

        try:
            addresses = {
                info[4][0].split("%")[0]
                for info in socket.getaddrinfo(host, None)
            }
        except socket.gaierror as exc:
            raise ValueError(f"Cannot resolve host: {host}") from exc

        for address in addresses:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                continue

            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_reserved
                or ip.is_multicast
                or ip.is_unspecified
            ):
                raise ValueError(
                    f"Blocked internal address for {host}: {address}"
                )

        return True

    def _read_response(self, resp: requests.Response):
        raw = resp.content[: self.max_response_size]

        encoding = resp.encoding or resp.apparent_encoding or "utf-8"

        try:
            text = raw.decode(encoding, errors="replace")
        except (LookupError, UnicodeDecodeError):
            text = raw.decode("utf-8", errors="replace")

        return {
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "body": text,
            "truncated": len(resp.content) > self.max_response_size,
        }

    def _trace_redirects(
        self,
        session: requests.Session,
        method: str,
        url: str,
        headers: dict | None,
        params: dict | None,
        data: dict | None,
        json_body: dict | None,
        max_redirects: int,
    ):
        chain = []
        current_url = url
        current_method = method.upper()
        current_headers = dict(headers or {})
        current_params = params
        current_data = data
        current_json = json_body
        limit = max(0, int(max_redirects))
        response = None

        for _ in range(limit + 1):
            self._validate_url(current_url)

            response = session.request(
                method=current_method,
                url=current_url,
                headers=current_headers,
                params=current_params,
                data=current_data,
                json=current_json,
                timeout=DEFAULT_TIMEOUT,
                allow_redirects=False,
            )

            chain.append({
                "url": current_url,
                "method": current_method,
                "status_code": response.status_code,
                "headers": dict(response.headers),
            })

            if not (response.is_redirect or response.is_permanent_redirect):
                return response, chain, False

            location = response.headers.get("Location")

            if not location:
                return response, chain, False

            next_url = requests.compat.urljoin(current_url, location)
            self._validate_url(next_url)

            redirect_scope = check_scope(next_url)

            if not redirect_scope["allowed"]:
                raise ValueError(
                    f"redirect blocked by scope: {next_url}"
                )

            previous = urlparse(current_url)
            following = urlparse(next_url)
            cross_origin = (previous.scheme, previous.netloc) != (following.scheme, following.netloc)

            if response.status_code == 303 or (
                cross_origin and response.status_code in (301, 302)
            ):
                current_method = "GET"
                current_data = None
                current_json = None

            if cross_origin:
                for name in list(current_headers):
                    if name.lower() in ("authorization", "cookie", "proxy-authorization"):
                        current_headers.pop(name)

            current_params = None
            current_url = next_url

        return response, chain, True

    def request(
        self,
        method: str,
        url: str,
        headers: dict | None = None,
        params: dict | None = None,
        data: dict | None = None,
        json: dict | None = None,
        follow_redirects: bool = True,
        max_redirects: int = MAX_REDIRECTS,
    ) -> dict:
        scope = check_scope(url)

        if not scope["allowed"]:
            return {
                "request": {
                    "method": method,
                    "url": url,
                },
                "error": scope["reason"],
                "scope": scope,
            }

        self._validate_url(url)

        session = requests.Session()

        request_headers = {"User-Agent": random_user_agent()}

        if headers:
            request_headers.update(headers)

        start = time.time()

        try:
            if follow_redirects:
                resp, chain, limit_reached = self._trace_redirects(
                    session=session,
                    method=method,
                    url=url,
                    headers=request_headers,
                    params=params,
                    data=data,
                    json_body=json,
                    max_redirects=max_redirects,
                )
            else:
                resp = session.request(
                    method=method,
                    url=url,
                    headers=request_headers,
                    params=params,
                    data=data,
                    json=json,
                    timeout=DEFAULT_TIMEOUT,
                    allow_redirects=False,
                )
                chain = []
                limit_reached = False

            duration = round(time.time() - start, 4)

            return {
                "request": {
                    "method": method,
                    "url": url,
                    "timeout": DEFAULT_TIMEOUT,
                },
                "final_url": resp.url,
                "redirect_chain": chain,
                "redirect_limit_reached": limit_reached,
                "response": self._read_response(resp),
                "timing": {
                    "seconds": duration,
                },
            }

        except Exception as e:
            return {
                "request": {
                    "method": method,
                    "url": url,
                },
                "error": str(e),
            }

    def get(self, url: str, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs):
        return self.request("POST", url, **kwargs)

    def put(self, url: str, **kwargs):
        return self.request("PUT", url, **kwargs)

    def delete(self, url: str, **kwargs):
        return self.request("DELETE", url, **kwargs)
