from __future__ import annotations

from urllib.parse import urlparse

from .models import ProbeResult
from .scope import ScopeEngine
from .util import join_url


def same_site_path(left: str, right: str) -> bool:
    a, b = urlparse(left), urlparse(right)
    path_a = (a.path or "/").rstrip("/") or "/"
    path_b = (b.path or "/").rstrip("/") or "/"
    return path_a.lower() == path_b.lower()


def canonical_host_redirect(current: str, location: str | None) -> str | None:
    """Return target hostname if Location only changes host (www) and keeps the path."""
    if not location:
        return None
    nxt = join_url(current, location.strip())
    a, b = urlparse(current), urlparse(nxt)
    host_a = (a.hostname or "").lower().rstrip(".")
    host_b = (b.hostname or "").lower().rstrip(".")
    if not host_a or not host_b or host_a == host_b:
        return None
    if not same_site_path(current, nxt):
        return None
    return host_b


class RedirectAnalyzer:
    def __init__(self, scope: ScopeEngine) -> None:
        self.scope = scope

    def next_url(self, current: str, location: str | None) -> str | None:
        if not location:
            return None
        return join_url(current, location.strip())

    def in_scope(self, url: str, source: str = "redirect") -> bool:
        parsed = urlparse(url)
        if not parsed.hostname:
            return True
        return self.scope.check_host(parsed.hostname, source, url=url, location=url)

    def chain_from(self, start_url: str, probes: list[ProbeResult], max_hops: int = 6) -> list[str]:
        chain = [start_url]
        current = start_url
        seen = {start_url}
        lookup = {p.url: p for p in probes}
        for _ in range(max_hops):
            probe = lookup.get(current)
            if probe is None or not probe.location:
                break
            nxt = self.next_url(current, probe.location)
            if not nxt or nxt in seen:
                break
            if not self.in_scope(nxt, source="redirect"):
                chain.append(nxt)
                break
            chain.append(nxt)
            seen.add(nxt)
            current = nxt
        return chain

    def looks_admin(self, chain: list[str]) -> bool:
        if len(chain) >= 2 and canonical_host_redirect(chain[0], chain[1]):
            return False
        blob = " ".join(chain).lower()
        tokens = ("/admin", "/login", "/signin", "/dashboard", "/auth", "/wp-login", "/administrator", "/panel")
        return any(token in blob for token in tokens)


def follow_in_scope(
    probe_fn,
    start: ProbeResult,
    analyzer: RedirectAnalyzer,
    max_hops: int = 5,
) -> list[ProbeResult]:
    """Follow Location only while the next hop is in scope. GET/HEAD only via probe_fn."""
    hops = [start]
    current = start
    seen = {start.url}
    for _ in range(max_hops):
        if current.status not in (301, 302, 303, 307, 308) or not current.location:
            break
        if canonical_host_redirect(current.url, current.location):
            break
        nxt = analyzer.next_url(current.url, current.location)
        if not nxt or nxt in seen:
            break
        if not analyzer.in_scope(nxt, source="redirect"):
            start.redirect_chain = [p.url for p in hops] + [nxt]
            return hops
        seen.add(nxt)
        nxt_probe = probe_fn(nxt)
        hops.append(nxt_probe)
        current = nxt_probe
    start.redirect_chain = [p.url for p in hops]
    return hops
