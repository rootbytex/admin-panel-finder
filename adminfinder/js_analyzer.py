from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .scope import ScopeEngine
from .util import join_url

PATH_HINTS = (
    "/admin",
    "/login",
    "/dashboard",
    "/console",
    "/api/admin",
    "/auth",
    "/wp-admin",
    "/wp-login",
    "/administrator",
    "/manage",
    "/management",
    "/backend",
    "/panel",
    "/signin",
    "/graphql",
    "/control",
    "/cp",
    "/index.php/admin",
    "/index.php/login",
)

ABS_URL_RE = re.compile(r"""https?://[^\s"'<>]+""", re.I)
QUOTED_PATH_RE = re.compile(r"""['"](/[a-zA-Z0-9_\-./?=&%]+)['"]""")
ASSIGN_URL_RE = re.compile(
    r"""(?:url|href|action|endpoint|path|route|api)\s*[:=]\s*['"]([^'"]+)['"]""",
    re.I,
)


@dataclass
class JSExtraction:
    urls: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)


class JSAnalyzer:
    def __init__(self, scope: ScopeEngine) -> None:
        self.scope = scope

    def extract(self, text: str, base_url: str = "") -> JSExtraction:
        result = JSExtraction()
        if not text:
            return result
        seen_url: set[str] = set()
        seen_path: set[str] = set()
        for match in ABS_URL_RE.findall(text):
            url = match.rstrip(").,;]")
            if url in seen_url:
                continue
            seen_url.add(url)
            host = urlparse(url).hostname
            if host and not self.scope.check_host(host, source="js-url", url=url):
                result.out_of_scope.append(url)
                continue
            result.urls.append(url)
            path = urlparse(url).path or "/"
            if _interesting_path(path) and path not in seen_path:
                seen_path.add(path)
                result.paths.append(path)
        for regex in (QUOTED_PATH_RE, ASSIGN_URL_RE):
            for match in regex.findall(text):
                value = match.strip()
                if value.startswith("http://") or value.startswith("https://"):
                    continue
                if not value.startswith("/"):
                    continue
                path = urlparse(value).path or value
                if not _interesting_path(path):
                    continue
                if path not in seen_path:
                    seen_path.add(path)
                    result.paths.append(path)
                if base_url:
                    abs_url = join_url(base_url, path)
                    host = urlparse(abs_url).hostname
                    if host and not self.scope.contains(host):
                        self.scope.check_host(host, source="js-path", url=abs_url)
        return result

    def extract_from_scripts(self, scripts: list[str], inline: list[str], base_url: str) -> JSExtraction:
        merged = JSExtraction()
        seen_p: set[str] = set()
        seen_u: set[str] = set()
        blobs = list(inline)
        for src in scripts:
            blobs.append(src)
        for blob in blobs:
            part = self.extract(blob, base_url=base_url)
            for url in part.urls:
                if url not in seen_u:
                    seen_u.add(url)
                    merged.urls.append(url)
            for path in part.paths:
                if path not in seen_p:
                    seen_p.add(path)
                    merged.paths.append(path)
            merged.out_of_scope.extend(part.out_of_scope)
        return merged


def _interesting_path(path: str) -> bool:
    lower = path.lower()
    return any(hint in lower for hint in PATH_HINTS)
