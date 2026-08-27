from __future__ import annotations

from urllib.parse import urljoin

from .cms import CMSDetector, CMSResult
from .constants import GENERIC_ADMIN_PATHS
from .models import ProbeResult
from .smart_path import (
    canonical_source,
    directory_seeds,
    framework_prefix_paths,
    path_key,
)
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
    "/index/admin",
    "/index/login",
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

CMS_PRIORITY_HINTS = {
    "wordpress": ("wp-login", "wp-admin"),
    "joomla": ("/administrator",),
    "drupal": ("/user/login", "/admin/config"),
    "codeigniter": ("/index.php/admin", "/index.php/login", "/index/admin", "/index/login"),
    "laravel": ("/horizon", "/nova", "/filament", "/login"),
    "django": ("/admin/login", "/django-admin"),
    "cpanel": ("/cpanel", "/whm"),
    "phpmyadmin": ("/phpmyadmin", "/pma"),
}


class PathDiscovery:
    def __init__(self) -> None:
        self.generic = load_admin_paths()
        self.cms = CMSDetector()
        self.sources: dict[str, str] = {}

    def source_of(self, path: str) -> str:
        return canonical_source(self.sources.get(path_key(path), "wordlist"))

    def remember(self, path: str, source: str) -> None:
        key = path_key(path)
        if key and key not in self.sources:
            self.sources[key] = canonical_source(source)

    def paths_for(
        self,
        cms: CMSResult | None,
        extra: list[str] | None = None,
        *,
        html_paths: list[str] | None = None,
        js_paths: list[str] | None = None,
        search_paths: list[str] | None = None,
        framework_detection: bool = True,
    ) -> list[str]:
        ordered: list[str] = []
        seen: set[str] = set()

        def add(path: str, source: str) -> None:
            normalized = normalize_path(path)
            key = path_key(normalized)
            if not normalized or key in seen:
                return
            seen.add(key)
            ordered.append(normalized)
            self.sources[key] = canonical_source(source)

        cms_name = cms.name if cms else None
        if cms and cms.admin_paths:
            for path in cms.admin_paths:
                add(path, "framework")
        if cms_name:
            for path in load_family_paths(cms_name):
                add(path, "framework")
        if framework_detection:
            for path in framework_prefix_paths(cms_name, html_paths):
                add(path, "framework")
        for path in search_paths or []:
            add(path, "search")
        for path in js_paths or []:
            add(path, "javascript")
        for path in extra or []:
            add(path, "html")
        for path in directory_seeds():
            add(path, "wordlist")
        for path in self.generic or GENERIC_ADMIN_PATHS:
            add(path, "wordlist")
        return prioritize_paths(ordered, cms_name=cms_name)

    def should_probe_cms_family(self, cms: CMSResult, family: str) -> bool:
        if not cms.name:
            return False
        return cms.name.lower() == family.lower() or any(
            family.lower() in hit.name.lower() for hit in cms.hits
        )


def prioritize_paths(paths: list[str], cms_name: str | None = None) -> list[str]:
    boost = CMS_PRIORITY_HINTS.get((cms_name or "").lower(), ())

    def score(path: str) -> tuple[int, int, str]:
        lower = path.lower()
        for idx, hint in enumerate(boost):
            if hint in lower:
                return (0, idx, lower)
        for idx, hint in enumerate(PRIORITY_PATH_HINTS):
            if hint in lower:
                return (1, idx, lower)
        return (2, len(PRIORITY_PATH_HINTS) + 1, lower)

    return sorted(paths, key=score)


def absolute_path(base_url: str, path: str) -> str:
    return urljoin(base_url if base_url.endswith("/") else base_url + "/", path.lstrip("/"))


def interesting_status(probe: ProbeResult) -> bool:
    if probe.status is None:
        return False
    if probe.status in (200, 401, 403, 301, 302, 303, 307, 308):
        return True
    return False
