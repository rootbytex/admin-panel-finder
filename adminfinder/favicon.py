from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin

from .models import ProbeResult
from .util import sha256_bytes
from .wordlists import config_dir

log = logging.getLogger("adminfinder.favicon")


@dataclass
class FaviconMatch:
    hash: str
    product: str
    type: str = "admin_panel"


class FaviconFingerprinter:
    def __init__(self, defs: list[dict[str, Any]] | None = None) -> None:
        self.defs = defs if defs is not None else load_favicon_defs()

    def hash_bytes(self, data: bytes | None) -> str:
        return sha256_bytes(data or b"")

    def match(self, digest: str | None) -> FaviconMatch | None:
        if not digest:
            return None
        lowered = digest.lower()
        for spec in self.defs:
            expected = str(spec.get("hash") or spec.get("sha256") or "").lower()
            if expected and expected == lowered:
                return FaviconMatch(
                    hash=expected,
                    product=str(spec.get("product") or spec.get("label") or "Unknown"),
                    type=str(spec.get("type") or "admin_panel"),
                )
        return None

    def inspect(self, body: bytes | None) -> tuple[str, FaviconMatch | None]:
        digest = self.hash_bytes(body)
        return digest, self.match(digest)

    def fetch(self, http, url: str) -> tuple[str | None, FaviconMatch | None]:
        """Never raise: network errors skip favicon matching."""
        try:
            probe = http.get(url)
        except Exception as extra:
            log.info("favicon skipped: %s", extra)
            return None, None
        if probe is None or probe.error or not probe.body:
            return None, None
        if probe.status not in (200, 201):
            return None, None
        digest, hit = self.inspect(probe.body)
        return digest, hit


def load_favicon_defs(path: str | None = None) -> list[dict[str, Any]]:
    target = path or str(config_dir() / "favicons.json")
    try:
        with open(target, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as extra:
        log.info("favicon config skipped: %s", extra)
        return []
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        items = data.get("fingerprints") or data.get("items") or []
        if isinstance(items, list):
            return [item for item in items if isinstance(item, dict)]
    return []


def icon_url_from(base_url: str, href: str | None) -> str:
    return urljoin(base_url, href or "/favicon.ico")


def probe_is_icon(probe: ProbeResult | None) -> bool:
    if probe is None or not probe.body:
        return False
    ctype = (probe.content_type or "").lower()
    if "image" in ctype or "icon" in ctype:
        return True
    return probe.body[:4] in (b"\x00\x00\x01\x00", b"\x89PNG", b"<svg", b"<SVG") or probe.body[:3] == b"GIF"
