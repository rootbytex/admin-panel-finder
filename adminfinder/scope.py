from __future__ import annotations

import ipaddress
import os
import re
from typing import Iterable, Optional
from urllib.parse import urlparse

from .models import OutOfScopeRecord


_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$", re.I)


def normalize_domain(value: str) -> str:
    """Normalize a registrable/root domain or hostname label sequence."""
    host = (value or "").strip().lower()
    if not host:
        return ""
    host = host.split("%")[0]
    if "://" in host:
        parsed = urlparse(host if "://" in host else f"http://{host}")
        host = parsed.hostname or host
    host = host.split("/")[0].split("?")[0].split("#")[0]
    host = host.split("@")[-1]
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif ":" in host and host.count(":") == 1:
        left, right = host.rsplit(":", 1)
        if right.isdigit():
            host = left
    host = host.strip(".").lower()
    if host.startswith("*."):
        rest = _idna_encode(host[2:])
        return f"*.{rest}" if rest else ""
    return _idna_encode(host)


def normalize_hostname(value: str) -> str:
    """Normalize a hostname, URL host, or wildcard pattern."""
    return normalize_domain(value)


def _idna_encode(host: str) -> str:
    if not host or _is_ip(host):
        return host
    labels = []
    for label in host.split("."):
        if not label:
            continue
        try:
            labels.append(label.encode("idna").decode("ascii"))
        except UnicodeError:
            labels.append(label)
    return ".".join(labels)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def load_scope(path: str) -> list[str]:
    patterns: list[str] = []
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            normalized = normalize_domain(line)
            if normalized and normalized not in patterns:
                patterns.append(normalized)
    return patterns


def is_in_scope(hostname: str, patterns: Iterable[str]) -> bool:
    host = normalize_hostname(hostname)
    if not host:
        return False
    if host.startswith("*."):
        host = host[2:]
    if _is_ip(host):
        for pattern in patterns:
            p = normalize_domain(pattern)
            if p == host:
                return True
        return False
    for pattern in patterns:
        p = normalize_domain(pattern)
        if not p:
            continue
        if p.startswith("*."):
            suffix = p[1:]  # .example.com
            apex = p[2:]
            if host == apex:
                continue
            if host.endswith(suffix) and len(host) > len(suffix):
                # Require a label boundary, already implied by leading dot.
                return True
        elif host == p:
            return True
    return False


class ScopeEngine:
    def __init__(self, patterns: Optional[list[str]] = None) -> None:
        self.patterns: list[str] = []
        self.out_of_scope: list[OutOfScopeRecord] = []
        self._seen_oos: set[tuple[str, str]] = set()
        if patterns:
            for pattern in patterns:
                self.add_pattern(pattern)

    @classmethod
    def default_for(cls, root: str) -> "ScopeEngine":
        domain = normalize_domain(root)
        engine = cls()
        if domain:
            engine.add_pattern(domain)
            engine.add_pattern(f"*.{domain}")
        return engine

    def add_pattern(self, pattern: str) -> None:
        normalized = normalize_domain(pattern)
        if normalized and normalized not in self.patterns:
            self.patterns.append(normalized)

    def load_file(self, path: str) -> None:
        for pattern in load_scope(path):
            self.add_pattern(pattern)

    def contains(self, hostname: str) -> bool:
        return is_in_scope(hostname, self.patterns)

    def url_in_scope(self, url: str) -> bool:
        host = None
        try:
            host = urlparse(url).hostname
        except ValueError:
            return False
        if not host:
            return False
        return self.contains(host)

    def record_out_of_scope(
        self,
        hostname: str,
        source: str,
        reason: str = "out_of_scope",
        url: Optional[str] = None,
        location: Optional[str] = None,
    ) -> None:
        host = normalize_hostname(hostname) or (hostname or "").strip().lower()
        key = (host, source)
        if key in self._seen_oos:
            return
        self._seen_oos.add(key)
        self.out_of_scope.append(
            OutOfScopeRecord(
                hostname=host,
                source=source,
                reason=reason,
                url=url,
                location=location,
            )
        )

    def check_host(
        self,
        hostname: str,
        source: str,
        url: Optional[str] = None,
        location: Optional[str] = None,
    ) -> bool:
        host = normalize_hostname(hostname)
        if not host:
            return False
        if self.contains(host):
            return True
        self.record_out_of_scope(host, source, url=url, location=location)
        return False

    def check_url(self, url: str, source: str) -> bool:
        try:
            parsed = urlparse(url)
        except ValueError:
            return False
        host = parsed.hostname
        if not host:
            # relative URL — treated as in-scope of the current origin
            if url.startswith("/") or url.startswith("?"):
                return True
            return False
        return self.check_host(host, source, url=url, location=url)


def default_scope_patterns(root: str) -> list[str]:
    domain = normalize_domain(root)
    if not domain:
        return []
    return [domain, f"*.{domain}"]


def scope_file_exists(path: Optional[str]) -> bool:
    return bool(path) and os.path.isfile(path)  # type: ignore[arg-type]
