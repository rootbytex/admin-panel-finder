from __future__ import annotations

import json
from pathlib import Path

from .constants import ADMIN_TITLE_HINTS
from .html_analyzer import HTMLAnalysis
from .models import ConfidenceLevel, Evidence, ProbeResult, confidence_level
from .wordlists import config_dir


DEFAULT_WEIGHTS = {
    "login_form": 30,
    "password_form": 30,
    "panel_signature": 25,
    "panel_title": 25,
    "platform_fingerprint": 25,
    "cms_signature": 20,
    "favicon_match": 15,
    "admin_redirect": 15,
    "auth_status": 12,
    "framework_match": 10,
    "favicon_asset": 10,
    "known_path": 10,
    "server_header": 10,
    "admin_title": 10,
    "auth_cookie": 5,
    "soft_404": -30,
    "generic_error": -20,
    "generic_login": -20,
    "generic_public": -25,
}

WEIGHTS = dict(DEFAULT_WEIGHTS)


def load_confidence_weights(path: str | Path | None = None) -> dict[str, int]:
    target = Path(path) if path else config_dir() / "confidence.json"
    weights = dict(DEFAULT_WEIGHTS)
    try:
        with target.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return weights
    blob = data.get("weights") if isinstance(data, dict) else None
    if isinstance(blob, dict):
        for key, value in blob.items():
            try:
                weights[str(key)] = int(value)
            except (TypeError, ValueError):
                continue
    elif isinstance(data, dict):
        for key, value in data.items():
            if key == "levels":
                continue
            try:
                weights[str(key)] = int(value)
            except (TypeError, ValueError):
                continue
    return weights


class ConfidenceEngine:
    def __init__(self, weights: dict[str, int] | None = None, config_path: str | None = None) -> None:
        self.weights = dict(weights or load_confidence_weights(config_path))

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
        login_form: bool = False,
        panel_signature: bool = False,
        cms_signature: bool = False,
        favicon_match: bool = False,
        framework_match: bool = False,
        auth_cookie: bool = False,
        extra: list[Evidence] | None = None,
    ) -> tuple[int, ConfidenceLevel, list[Evidence]]:
        evidence: list[Evidence] = []
        seen: set[str] = set()
        w = self.weights

        def add(key: str, message: str, weight: int) -> None:
            if key in seen or weight == 0:
                return
            seen.add(key)
            evidence.append(Evidence(key=key, message=message, weight=weight))

        if login_form or (html and html.has_password_form):
            add("login_form", "login form", w.get("login_form", w.get("password_form", 30)))
        if probe.title and _panel_title(probe.title):
            add("admin_title", f"admin-specific title: {probe.title}", w.get("admin_title", w.get("panel_title", 10)))
        elif html and html.title and _panel_title(html.title):
            add("admin_title", f"admin-specific title: {html.title}", w.get("admin_title", w.get("panel_title", 10)))
        if panel_signature or platform_fingerprint:
            add("panel_signature", "known panel signature", w.get("panel_signature", w.get("platform_fingerprint", 25)))
        if cms_signature:
            add("cms_signature", "CMS signature", w.get("cms_signature", 20))
        if favicon_match or favicon_or_asset:
            add("favicon_match", "favicon fingerprint match", w.get("favicon_match", w.get("favicon_asset", 15)))
        if framework_match:
            add("framework_match", "framework match", w.get("framework_match", 10))
        if admin_redirect:
            add("admin_redirect", "admin/login redirect chain", w.get("admin_redirect", 15))
        if known_panel_path:
            add("known_path", "known panel path", w.get("known_path", 10))
        if server_header_evidence:
            add("server_header", "server/header evidence", w.get("server_header", 10))
        if auth_cookie:
            add("auth_cookie", "authentication cookie", w.get("auth_cookie", 5))
        if probe.status in (401, 403) and known_panel_path:
            add("auth_status", f"HTTP {probe.status} on panel path", w.get("auth_status", 12))
        if soft_404:
            add("soft_404", "matches soft-404 baseline", w.get("soft_404", -30))
        if generic_login:
            add("generic_error", "generic error/login page", w.get("generic_error", w.get("generic_login", -20)))
        if generic_public:
            add("generic_public", "generic public page", w.get("generic_public", -25))
        for item in extra or []:
            add(item.key, item.message, item.weight)

        total = sum(item.weight for item in evidence)
        total = max(0, min(100, total))
        return total, confidence_level(total), evidence


def _panel_title(title: str) -> bool:
    lower = title.lower()
    return any(token in lower for token in ADMIN_TITLE_HINTS)
