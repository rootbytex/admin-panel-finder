from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from .html_analyzer import HTMLAnalysis
from .js_analyzer import JSAnalyzer, JSExtraction
from .scope import ScopeEngine
from .wordlists import normalize_path

DEFAULT_HINTS = (
    "/admin",
    "/dashboard",
    "/backend",
    "/management",
    "/control",
    "/cp",
    "/panel",
    "/login",
    "/signin",
    "/console",
    "/manage",
    "/wp-admin",
    "/administrator",
)

_ABS_RE = re.compile(r"""https?://[^\s"'<>]+""", re.I)
_PATH_RE = re.compile(r"""['"](/[a-zA-Z0-9_\-./]+)['"]""")


class EndpointDiscovery:
    def __init__(
        self,
        scope: ScopeEngine,
        *,
        max_candidates: int = 40,
        max_depth: int = 1,
        hints: tuple[str, ...] = DEFAULT_HINTS,
    ) -> None:
        self.scope = scope
        self.max_candidates = max(1, int(max_candidates))
        self.max_depth = max(0, int(max_depth))
        self.hints = hints
        self.js = JSAnalyzer(scope)
        self._seen: set[str] = set()
        self._queue: list[str] = []
        self.sources: dict[str, str] = {}

    def add_path(self, path: str, source: str = "html") -> bool:
        normalized = normalize_path(path)
        if not normalized or not self._interesting(normalized):
            return False
        key = (normalized.rstrip("/") or "/").lower()
        if key in self._seen:
            return False
        if len(self._queue) >= self.max_candidates:
            return False
        self._seen.add(key)
        self._queue.append(normalized)
        self.sources[key] = source
        return True

    def from_html(self, html: HTMLAnalysis, base_url: str) -> list[str]:
        added: list[str] = []
        blobs = list(html.links) + list(html.scripts) + list(html.stylesheets)
        for raw in blobs:
            path = self._to_in_scope_path(raw, base_url)
            if path and self.add_path(path, "html"):
                added.append(path)
        for form in html.forms:
            path = self._to_in_scope_path(form.action, base_url)
            if path and self.add_path(path, "html"):
                added.append(path)
        return added

    def from_text(self, text: str, base_url: str) -> list[str]:
        added: list[str] = []
        extracted = self.js.extract(text or "", base_url=base_url)
        for path in extracted.paths:
            if self.add_path(path, "javascript"):
                added.append(path)
        for match in _PATH_RE.findall(text or ""):
            if self.add_path(match, "javascript") and match not in added:
                added.append(match)
        for url in _ABS_RE.findall(text or ""):
            path = self._to_in_scope_path(url, base_url)
            if path and self.add_path(path, "javascript") and path not in added:
                added.append(path)
        return added

    def from_js(self, extraction: JSExtraction) -> list[str]:
        added: list[str] = []
        for path in extraction.paths:
            if self.add_path(path, "javascript"):
                added.append(path)
        return added

    def candidates(self, source: str | None = None) -> list[str]:
        if not source:
            return list(self._queue)
        wanted = source.lower()
        return [
            path
            for path in self._queue
            if self.sources.get((path.rstrip("/") or "/").lower()) == wanted
        ]

    def script_urls(self, html: HTMLAnalysis, base_url: str, limit: int = 8) -> list[str]:
        urls: list[str] = []
        seen: set[str] = set()
        for src in html.scripts:
            abs_url = urljoin(base_url, src)
            host = urlparse(abs_url).hostname
            if not host or not self.scope.contains(host):
                continue
            if abs_url in seen:
                continue
            seen.add(abs_url)
            urls.append(abs_url)
            if len(urls) >= limit:
                break
        return urls

    def _to_in_scope_path(self, raw: str, base_url: str) -> str:
        value = (raw or "").strip()
        if not value or value.startswith(("#", "mailto:", "javascript:")):
            return ""
        if value.startswith("http://") or value.startswith("https://"):
            parsed = urlparse(value)
            host = parsed.hostname
            if not host or not self.scope.check_host(host, source="html-js", url=value):
                return ""
            return normalize_path(parsed.path or "/")
        if value.startswith("//"):
            parsed = urlparse("https:" + value)
            host = parsed.hostname
            if not host or not self.scope.check_host(host, source="html-js", url=value):
                return ""
            return normalize_path(parsed.path or "/")
        path = urlparse(value).path or value
        return normalize_path(path)

    def _interesting(self, path: str) -> bool:
        lower = path.lower()
        return any(hint in lower for hint in self.hints)
