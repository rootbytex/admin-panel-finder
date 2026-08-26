from __future__ import annotations

from .constants import ADMIN_TITLE_HINTS
from .html_analyzer import HTMLAnalysis
from .models import ConfidenceLevel, Evidence, ProbeResult, confidence_level


WEIGHTS = {
    "password_form": 30,
    "panel_title": 25,
    "platform_fingerprint": 25,
    "admin_redirect": 15,
    "favicon_asset": 10,
    "known_path": 10,
    "server_header": 10,
    "auth_status": 12,
    "soft_404": -30,
    "generic_login": -20,
    "generic_public": -25,
}


class ConfidenceEngine:
    def score(
        self,
        probe: ProbeResult,
        html: HTMLAnalysis | None = None,
        *,
        platform_fingerprint: bool = False,
        favicon_or_asset: bool = False,
        known_panel_path: bool = False,
        admin_redirect: bool = False,
        server_header_evidence: bool = False,
        soft_404: bool = False,
        generic_login: bool = False,
        generic_public: bool = False,
        extra: list[Evidence] | None = None,
    ) -> tuple[int, ConfidenceLevel, list[Evidence]]:
        evidence: list[Evidence] = []
        seen: set[str] = set()

        def add(key: str, message: str, weight: int) -> None:
            if key in seen or weight == 0:
                return
            seen.add(key)
            evidence.append(Evidence(key=key, message=message, weight=weight))

        if html and html.has_password_form:
            add("password_form", "password form", WEIGHTS["password_form"])
        if probe.title and _panel_title(probe.title):
            add("panel_title", f"panel-specific title: {probe.title}", WEIGHTS["panel_title"])
        elif html and html.title and _panel_title(html.title):
            add("panel_title", f"panel-specific title: {html.title}", WEIGHTS["panel_title"])
        if platform_fingerprint:
            add("platform_fingerprint", "platform-specific fingerprint", WEIGHTS["platform_fingerprint"])
        if admin_redirect:
            add("admin_redirect", "admin/login redirect chain", WEIGHTS["admin_redirect"])
        if favicon_or_asset:
            add("favicon_asset", "favicon/asset fingerprint", WEIGHTS["favicon_asset"])
        if known_panel_path:
            add("known_path", "known panel path", WEIGHTS["known_path"])
        if server_header_evidence:
            add("server_header", "server/header evidence", WEIGHTS["server_header"])
        if probe.status in (401, 403) and known_panel_path:
            add("auth_status", f"HTTP {probe.status} on panel path", WEIGHTS["auth_status"])
        if soft_404:
            add("soft_404", "matches soft-404 baseline", WEIGHTS["soft_404"])
        if generic_login:
            add("generic_login", "generic login page", WEIGHTS["generic_login"])
        if generic_public:
            add("generic_public", "generic public page", WEIGHTS["generic_public"])
        for item in extra or []:
            add(item.key, item.message, item.weight)

        total = sum(item.weight for item in evidence)
        total = max(0, min(100, total))
        return total, confidence_level(total), evidence


def _panel_title(title: str) -> bool:
    lower = title.lower()
    return any(token in lower for token in ADMIN_TITLE_HINTS)
