from __future__ import annotations

import logging
import re
from urllib.parse import parse_qs, unquote, urlparse

from .scope import ScopeEngine
from .wordlists import normalize_path

log = logging.getLogger("adminfinder.search")

ADMIN_QUERY = "(admin OR login OR wp-admin OR administrator OR cpanel OR phpmyadmin OR dashboard)"
HREF_RE = re.compile(r"""href=["']([^"']+)["']""", re.I)
UDDG_RE = re.compile(r"[?&]uddg=([^&]+)", re.I)


def search_queries(root: str) -> list[str]:
    host = (root or "").strip().lower()
    if not host:
        return []
    return [
        f"site:{host} inurl:admin",
        f"site:{host} inurl:login",
        f"site:{host} {ADMIN_QUERY}",
    ]


def normalize_result_url(raw: str) -> str:
    value = unquote((raw or "").strip())
    if not value:
        return ""
    match = UDDG_RE.search(value)
    if match:
        value = unquote(match.group(1))
    parsed = urlparse(value)
    if parsed.scheme in {"http", "https"} and parsed.hostname:
        return value.split("#", 1)[0]
    qs = parse_qs(parsed.query)
    for key in ("uddg", "u", "url"):
        if qs.get(key):
            return str(qs[key][0]).split("#", 1)[0]
    return ""


def extract_result_urls(html: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for href in HREF_RE.findall(html or ""):
        url = normalize_result_url(href)
        if not url or url in seen:
            continue
        seen.add(url)
        found.append(url)
    return found


def to_in_scope_paths(urls: list[str], scope: ScopeEngine, source: str = "search") -> list[str]:
    paths: list[str] = []
    seen: set[str] = set()
    for url in urls:
        parsed = urlparse(url)
        host = parsed.hostname
        if not host:
            continue
        if not scope.check_host(host, source=source, url=url):
            continue
        path = normalize_path(parsed.path or "/")
        if not path or path == "/":
            continue
        key = (path.rstrip("/") or "/").lower()
        if key in seen:
            continue
        seen.add(key)
        paths.append(path)
    return paths


def candidates_from_search_html(
    html: str,
    scope: ScopeEngine,
    *,
    limit: int = 40,
) -> list[str]:
    """search result → normalize → scope check → dedupe → candidate paths.

    Out-of-scope hosts are recorded by ScopeEngine and never returned for probing.
    Results are candidates only — never treated as confirmed panels.
    """
    urls = extract_result_urls(html)
    paths = to_in_scope_paths(urls, scope, source="search")
    return paths[: max(1, int(limit))]


def fetch_search_paths(root: str, scope: ScopeEngine, timeout: float = 6.0, limit: int = 40) -> list[str]:
    """Optional candidate source. Failures never abort the scan. Out-of-scope URLs are recorded, not probed."""
    try:
        import requests
    except Exception as extra:
        log.info("search-discovery skipped: %s", extra)
        return []
    collected: list[str] = []
    seen: set[str] = set()
    headers = {"User-Agent": "AdminPanelFinder/2.3 (authorized recon; candidate discovery)"}
    for query in search_queries(root)[:2]:
        url = "https://html.duckduckgo.com/html/"
        try:
            resp = requests.post(
                url,
                data={"q": query},
                timeout=(3.0, min(5.0, timeout)),
                headers=headers,
            )
            if resp.status_code != 200:
                log.info("search-discovery HTTP %s", resp.status_code)
                continue
            for path in candidates_from_search_html(resp.text, scope, limit=limit):
                key = path.lower()
                if key in seen:
                    continue
                seen.add(key)
                collected.append(path)
                if len(collected) >= limit:
                    return collected
        except Exception as extra:
            log.info("search-discovery skipped: %s", extra)
            continue
    return collected
    """Optional candidate source. Failures never abort the scan. Out-of-scope URLs are recorded, not probed."""
    try:
        import requests
    except Exception as extra:
        log.info("search-discovery skipped: %s", extra)
        return []
    collected: list[str] = []
    seen: set[str] = set()
    headers = {"User-Agent": "AdminPanelFinder/2.3 (authorized recon; candidate discovery)"}
    for query in search_queries(root)[:2]:
        url = "https://html.duckduckgo.com/html/"
        try:
            resp = requests.post(
                url,
                data={"q": query},
                timeout=(3.0, min(5.0, timeout)),
                headers=headers,
            )
            if resp.status_code != 200:
                log.info("search-discovery HTTP %s", resp.status_code)
                continue
            urls = extract_result_urls(resp.text)
            for path in to_in_scope_paths(urls, scope):
                key = path.lower()
                if key in seen:
                    continue
                seen.add(key)
                collected.append(path)
                if len(collected) >= limit:
                    return collected
        except Exception as extra:
            log.info("search-discovery skipped: %s", extra)
            continue
    return collected
