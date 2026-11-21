import html as html_module
import re
from typing import Dict
from urllib.parse import parse_qs, quote_plus, unquote, urlsplit

import requests

try:
    from latest_user_agents import get_random_user_agent
    UA = get_random_user_agent()
    if not isinstance(UA, str):
        UA = "Mozilla/5.0"
except Exception:
    UA = "Mozilla/5.0"


DUCKDUCKGO_URL = "https://html.duckduckgo.com/html/?q="
TAG = re.compile(r"<[^>]+>")


def _decode_body(resp: requests.Response) -> str:
    encoding = resp.encoding

    if not encoding or encoding.lower() in ("iso-8859-1", "latin-1"):
        encoding = resp.apparent_encoding or "utf-8"

    return resp.content.decode(encoding, errors="replace")


def _unwrap_link(link: str) -> str:
    """Turn a DuckDuckGo redirect link back into the destination URL."""

    link = html_module.unescape(link.strip())

    if link.startswith("//"):
        link = "https:" + link

    parsed = urlsplit(link)

    if parsed.hostname and parsed.hostname.endswith("duckduckgo.com") and parsed.path.startswith("/l/"):
        target = parse_qs(parsed.query).get("uddg")

        if target:
            return unquote(target[0])

    return link


def web_search(query: str, limit: int = 10) -> Dict:
    query = query.strip()
    url = DUCKDUCKGO_URL + quote_plus(query)

    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Connection": "keep-alive",
        "Referer": "https://duckduckgo.com/",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-User": "?1",
        "Cache-Control": "max-age=0"
    }

    try:
        resp = requests.get(url, headers=headers, timeout=10)
        resp.raise_for_status()

        page = _decode_body(resp)

        titles = re.findall(r'class="result__a"[^>]*>(.*?)</a>', page, re.S)
        links = re.findall(r'class="result__a"[^>]*href="([^"]+)"', page, re.S)
        snippets = re.findall(r'class="result__snippet"[^>]*>(.*?)</(?:a|div|td)>', page, re.S)

        results = []

        for i in range(min(limit, len(links), len(titles))):
            snippet = TAG.sub("", snippets[i]) if i < len(snippets) else ""

            results.append({
                "title": html_module.unescape(TAG.sub("", titles[i])).strip(),
                "url": _unwrap_link(links[i]),
                "snippet": html_module.unescape(snippet).strip(),
            })

        return {
            "query": query,
            "count": len(results),
            "results": results
        }

    except Exception as e:
        return {
            "query": query,
            "error": str(e),
            "results": []
        }
