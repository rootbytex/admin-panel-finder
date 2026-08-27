from __future__ import annotations

from urllib.parse import urljoin

from .cms import CMSDetector, CMSResult
from .constants import GENERIC_ADMIN_PATHS
from .framework_paths import expand_framework_paths, infer_prefixes
from .models import ProbeResult
from .wordlists import load_admin_paths, load_family_paths, normalize_path


PRIORITY_PATH_HINTS = (
    "wp-login",
    "wp-admin",
    "/administrator",
    "/phpmyadmin",
    "/cpanel",
    "/webmail",
    "/owa",
    "/index.php/admin",
    "/index.php/login",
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
        self.sources: dict[str, str] = {}

    def source_of(self, path: str) -> str:
        key = (normalize_path(path).rstrip("/") or "/").lower()
        return self.sources.get(key, "wordlist")

    def paths_for(
        self,
        cms: CMSResult | None,
        extra: list[str] | None = None,
        *,
        html_paths: list[str] | None = None,
        framework_detection: bool = True,
    ) -> list[str]:
        ordered: list[str] = []
        seen: set[str] = set()

        def add(path: str, source: str) -> None:
            normalized = normalize_path(path)
            key = (normalized.rstrip("/") or "/").lower()
            if not normalized or key in seen:
                return
            seen.add(key)
            ordered.append(normalized)
            self.sources[key] = source

        if cms and cms.admin_paths:
            for path in cms.admin_paths:
                add(path, "cms")
        if cms and cms.name:
            for path in load_family_paths(cms.name):
                add(path, "cms")
            if framework_detection:
                prefixes = infer_prefixes(html_paths)
                for path in expand_framework_paths(cms.name, extra_prefixes=prefixes):
                    add(path, "framework")
        elif framework_detection:
            prefixes = infer_prefixes(html_paths)
            if prefixes:
                for path in expand_framework_paths("codeigniter", extra_prefixes=prefixes):
                    add(path, "framework")
        for path in extra or []:
            add(path, "discovery")
        for path in self.generic or GENERIC_ADMIN_PATHS:
            add(path, "wordlist")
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
