from __future__ import annotations

import json
import logging
import re
from typing import Any
from urllib.parse import urlparse

from .scope import ScopeEngine, normalize_hostname
from .wordlists import normalize_path

log = logging.getLogger("adminfinder.passive")

ADMIN_PATH_HINT = re.compile(
    r"(admin|login|signin|wp-login|wp-admin|phpmyadmin|cpanel|dashboard|portal|console|manager)",
    re.I,
)


def parse_crt_json(payload: Any) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    if not isinstance(payload, list):
        return names
    for row in payload:
        if not isinstance(row, dict):
            continue
        raw = str(row.get("name_value") or row.get("common_name") or "")
        for part in raw.replace(",", "\n").splitlines():
            host = normalize_hostname(part.strip().lstrip("*."))
            if not host or host in seen:
                continue
            seen.add(host)
            names.append(host)
    return names


def parse_wayback_cdx(payload: Any) -> list[str]:
    paths: list[str] = []
    seen: set[str] = set()
    rows = payload
    if isinstance(payload, list) and payload and payload[0] == ["original"]:
        rows = payload[1:]
    if not isinstance(rows, list):
        return paths
    for row in rows:
        url = ""
        if isinstance(row, list) and row:
            url = str(row[0])
        elif isinstance(row, str):
            url = row
        if not url:
            continue
        parsed = urlparse(url if "://" in url else f"http://{url}")
        path = normalize_path(parsed.path or "/")
        if not path or path == "/" or path in seen:
            continue
        if not ADMIN_PATH_HINT.search(path):
            continue
        seen.add(path)
        paths.append(path)
    return paths


def fetch_crt_hosts(root: str, timeout: float = 12.0) -> list[str]:
    import requests

    url = f"https://crt.sh/?q=%25.{root}&output=json"
    try:
        resp = requests.get(url, timeout=(3.0, min(5.0, timeout)), headers={"User-Agent": "AdminPanelFinder/2.2"})
        if resp.status_code != 200:
            log.info("crt.sh HTTP %s", resp.status_code)
            return []
        return parse_crt_json(resp.json())
    except Exception as exc:
        log.info("crt.sh skipped: %s", exc)
        return []


def fetch_wayback_paths(root: str, timeout: float = 12.0, limit: int = 250) -> list[str]:
    import requests

    url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url=*.{root}/*&output=json&fl=original&collapse=urlkey&limit={limit}"
        "&filter=original:.*(admin|login|wp-|phpmyadmin|cpanel|portal|dashboard).*"
    )
    try:
        resp = requests.get(url, timeout=(3.0, min(5.0, timeout)), headers={"User-Agent": "AdminPanelFinder/2.2"})
        if resp.status_code != 200:
            log.info("wayback HTTP %s", resp.status_code)
            return []
        try:
            data = resp.json()
        except json.JSONDecodeError:
            data = [line.strip() for line in resp.text.splitlines() if line.strip()]
        return parse_wayback_cdx(data)
    except Exception as exc:
        log.info("wayback skipped: %s", exc)
        return []


def in_scope_hosts(names: list[str], scope: ScopeEngine) -> list[str]:
    out: list[str] = []
    for name in names:
        if scope.check_host(name, source="crt.sh"):
            out.append(name)
    return out
