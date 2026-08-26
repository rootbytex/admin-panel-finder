from __future__ import annotations

from urllib.parse import urljoin

from .cms import CMSDetector, CMSResult
from .constants import GENERIC_ADMIN_PATHS
from .models import ProbeResult
from .wordlists import load_admin_paths, normalize_path


PRIORITY_PATH_HINTS = (
    "wp-login",
    "wp-admin",
    "/administrator",
    "/phpmyadmin",
    "/cpanel",
    "/webmail",
    "/owa",
    "/admin/login",
    "/user/login",
    "/account/login",
    "/auth/login",
    "/yonetim",
    "/giris",
    "login.aspx",
    "/login",
    "/signin",
    "/dashboard",
    "/portal",
    "/admin",
    "/panel",
    "/console",
    "/manage",
    "/backend",
    "/manager/html",
)


class PathDiscovery:
    def __init__(self) -> None:
        self.generic = load_admin_paths()
        self.cms = CMSDetector()

    def paths_for(self, cms: CMSResult | None, extra: list[str] | None = None) -> list[str]:
        ordered: list[str] = []
        seen: set[str] = set()

        def add(path: str) -> None:
            normalized = normalize_path(path)
            key = (normalized.rstrip("/") or "/").lower()
            if not normalized or key in seen:
                return
            seen.add(key)
            ordered.append(normalized)

        if cms and cms.admin_paths:
            for path in cms.admin_paths:
                add(path)
        for path in extra or []:
            add(path)
        for path in self.generic or GENERIC_ADMIN_PATHS:
            add(path)
        return prioritize_paths(ordered)

    def should_probe_cms_family(self, cms: CMSResult, family: str) -> bool:
        if not cms.name:
            return False
        return cms.name.lower() == family.lower() or any(
            family.lower() in hit.name.lower() for hit in cms.hits
        )


def prioritize_paths(paths: list[str]) -> list[str]:
    def score(path: str) -> tuple[int, str]:
        lower = path.lower()
        for idx, hint in enumerate(PRIORITY_PATH_HINTS):
            if hint in lower:
                return (idx, lower)
        return (len(PRIORITY_PATH_HINTS) + 1, lower)

    return sorted(paths, key=score)


def absolute_path(base_url: str, path: str) -> str:
    return urljoin(base_url if base_url.endswith("/") else base_url + "/", path.lstrip("/"))


def interesting_status(probe: ProbeResult) -> bool:
    if probe.status is None:
        return False
    if probe.status in (200, 401, 403, 301, 302, 303, 307, 308):
        return True
    return False
