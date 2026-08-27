from __future__ import annotations

from .cms import CMSResult
from .confidence import ConfidenceEngine
from .constants import ADMIN_TITLE_HINTS
from .html_analyzer import HTMLAnalysis
from .models import Evidence, PanelFinding, PanelType, ProbeResult, confidence_level
from .redirect import canonical_host_redirect
from .login_form import detect_login_form
from .status_class import classify_http_status, fingerprint_403
from .util import canonical_url, header_get, hostname_from_url, port_from_url, scheme_from_url
from .waf import detect_waf


class CorrelationEngine:
    def __init__(self, confidence_file: str | None = None) -> None:
        self.confidence = ConfidenceEngine(config_path=confidence_file)

    def classify(
        self,
        probe: ProbeResult,
        html: HTMLAnalysis | None,
        cms: CMSResult,
        *,
        path: str,
        soft_404: bool,
        admin_redirect: bool,
        favicon_hit: bool,
        known_path: bool,
    ) -> PanelFinding | None:
        if probe.status is None and not probe.location:
            return None
        if probe.status in (301, 302, 303, 307, 308):
            if canonical_host_redirect(probe.url, probe.location):
                return None
            if known_path and not admin_redirect and not (html and html.has_password_form):
                return None
        if soft_404 and probe.status not in (401, 403, 301, 302, 303, 307, 308):
            # keep only if other strong signals survive the penalty
            pass

        platform = bool(cms.name and cms.confidence >= 18 and len((cms.hits[0].matches if cms.hits else [])) >= 2)
        if cms.name and cms.confidence >= 25:
            platform = True
        login = detect_login_form(html, probe.body_text or "", probe.title or "")
        server_ev = _server_evidence(probe, cms)
        generic_login = _is_generic_login(html, cms, path, probe)
        generic_public = _is_generic_public(probe, html, path, cms)
        auth_cookie = _auth_cookie(probe)
        framework_hit = bool(cms.name and cms.name.lower() in {"laravel", "codeigniter", "django", "aspnet"})

        extra_ev = []
        if probe.status == 403:
            for note in fingerprint_403(probe):
                extra_ev.append(Evidence(key="http_403", message=note, weight=2 if note == "http_403" else 0))

        score, level, evidence = self.confidence.score(
            probe,
            html,
            platform_fingerprint=platform,
            favicon_or_asset=favicon_hit,
            known_panel_path=known_path,
            admin_redirect=admin_redirect,
            server_header_evidence=server_ev,
            soft_404=soft_404,
            generic_login=generic_login,
            generic_public=generic_public,
            login_form=login.is_login,
            panel_signature=platform,
            cms_signature=bool(cms.name and cms.confidence >= 18),
            favicon_match=favicon_hit,
            framework_match=framework_hit,
            auth_cookie=auth_cookie,
            extra=extra_ev,
        )
        panel_type = _panel_type(cms, html, path, probe)
        cms_name = cms.label if cms.name else ""
        category = classify_http_status(probe.status)
        if login.is_login and probe.status in (200, 201, 401, 403):
            category = "admin_panel"
        elif probe.status == 403:
            category = "protected_panel"
        elif probe.status == 401:
            category = "auth_required"
        if panel_type == PanelType.GENERIC_LOGIN.value and score < 35:
            return None
        if level.value == "IGNORE" and probe.status not in (401, 403):
            if not (
                admin_redirect
                and probe.status in (301, 302, 303, 307, 308)
                and not canonical_host_redirect(probe.url, probe.location)
            ):
                return None
            score = max(score, 40)
            level = confidence_level(score)
        if level.value == "IGNORE" and probe.status in (401, 403):
            if known_path or login.is_login or platform:
                score = max(score, 40)
                level = confidence_level(score)

        finding = PanelFinding(
            url=probe.url,
            canonical_url=canonical_url(probe.url),
            host=probe.host or hostname_from_url(probe.url) or "",
            port=probe.port or port_from_url(probe.url),
            scheme=probe.scheme or scheme_from_url(probe.url),
            type=panel_type,
            status=probe.status,
            confidence=score,
            evidence=[item.key for item in evidence],
            evidence_detail=[item.message for item in evidence],
            redirect_chain=list(probe.redirect_chain or []),
            cms=cms_name,
            technology=cms_name or ("Unknown CMS" if login.is_login else ""),
            category=category if category != "candidate" else ("admin_panel" if login.is_login or platform else "candidate"),
            server=probe.server,
            title=probe.title or (html.title if html else ""),
            level=level.value,
            waf=detect_waf(probe.headers, probe.server),
            soft_404=soft_404,
            status_class=classify_http_status(probe.status),
        )
        return finding

    def merge(self, findings: list[PanelFinding]) -> list[PanelFinding]:
        grouped: dict[str, PanelFinding] = {}
        for item in findings:
            key = item.canonical_url
            existing = grouped.get(key)
            if existing is None:
                grouped[key] = item
                continue
            if item.confidence > existing.confidence:
                item.evidence = _uniq(existing.evidence + item.evidence)
                item.evidence_detail = _uniq((existing.evidence_detail or []) + (item.evidence_detail or []))
                if not item.redirect_chain:
                    item.redirect_chain = existing.redirect_chain
                if not item.discovery_source:
                    item.discovery_source = existing.discovery_source
                grouped[key] = item
            else:
                existing.evidence = _uniq(existing.evidence + item.evidence)
                existing.evidence_detail = _uniq((existing.evidence_detail or []) + (item.evidence_detail or []))
                if item.redirect_chain and not existing.redirect_chain:
                    existing.redirect_chain = item.redirect_chain
        ordered = sorted(grouped.values(), key=lambda f: (-f.confidence, f.url))
        return ordered


def _auth_cookie(probe: ProbeResult) -> bool:
    blob = header_get(probe.headers, "set-cookie").lower()
    tokens = (
        "session",
        "wordpress_",
        "laravel_session",
        "ci_session",
        "csrftoken",
        "joomla",
        "phpmyadmin",
        "grafana_session",
        "jsessionid",
    )
    return any(token in blob for token in tokens)


def _uniq(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def _server_evidence(probe: ProbeResult, cms: CMSResult) -> bool:
    blob = " ".join(
        [
            probe.server or "",
            " ".join(f"{k}:{v}" for k, v in (probe.headers or {}).items()),
        ]
    ).lower()
    tokens = (
        "cpanel",
        "whm",
        "plesk",
        "directadmin",
        "webmin",
        "hestia",
        "cyberpanel",
        "ispconfig",
        "phpmyadmin",
        "x-jenkins",
        "gitlab",
        "grafana",
        "kibana",
        "cockpit",
        "portainer",
        "wordpress",
        "drupal",
        "x-redirect-by",
        "x-generator",
    )
    if any(token in blob for token in tokens):
        return True
    return bool(cms.name and any("header" in m for hit in cms.hits for m in hit.matches))


def _is_generic_login(html: HTMLAnalysis | None, cms: CMSResult, path: str, probe: ProbeResult) -> bool:
    if cms.name and cms.confidence >= 20:
        return False
    title = (probe.title or (html.title if html else "") or "").lower()
    if any(token in title for token in ADMIN_TITLE_HINTS):
        return False
    if html and html.has_password_form:
        if "/admin" in path.lower() or "/wp-" in path.lower():
            return False
        return True
    return False


def _is_generic_public(probe: ProbeResult, html: HTMLAnalysis | None, path: str, cms: CMSResult) -> bool:
    if cms.name:
        return False
    if path.rstrip("/") in ("", "/"):
        if html and html.has_password_form:
            return False
        return True
    if probe.status == 200 and html and not html.has_password_form and not html.admin_keyword:
        return True
    return False


def _panel_type(cms: CMSResult, html: HTMLAnalysis | None, path: str, probe: ProbeResult) -> str:
    if cms.panel_type:
        mapping = {
            "wordpress": PanelType.WORDPRESS_ADMIN.value,
            "joomla": PanelType.JOOMLA_ADMIN.value,
            "drupal": PanelType.DRUPAL_ADMIN.value,
            "magento": PanelType.MAGENTO_ADMIN.value,
            "prestashop": PanelType.PRESTASHOP_ADMIN.value,
            "opencart": PanelType.OPENCART_ADMIN.value,
            "cpanel": PanelType.CPANEL.value,
            "plesk": PanelType.PLESK.value,
            "directadmin": PanelType.DIRECTADMIN.value,
            "webmin": PanelType.WEBMIN.value,
            "cockpit": PanelType.COCKPIT.value,
            "phpmyadmin": PanelType.PHPMYADMIN.value,
            "adminer": PanelType.ADMINER.value,
            "roundcube": PanelType.ROUNDCUBE.value,
            "grafana": PanelType.GRAFANA.value,
            "kibana": PanelType.KIBANA.value,
            "jenkins": PanelType.JENKINS.value,
            "gitlab": PanelType.GITLAB.value,
            "portainer": PanelType.PORTAINER.value,
            "hestia": PanelType.HESTIA.value,
            "vesta": PanelType.HESTIA.value,
            "cyberpanel": PanelType.CYBERPANEL.value,
            "ispconfig": PanelType.ISPCONFIG.value,
            "virtualmin": PanelType.VIRTUALMIN.value,
            "aapanel": PanelType.AAPANEL.value,
            "cwp": PanelType.CWP.value,
            "ghost": PanelType.GHOST_ADMIN.value,
            "laravel": PanelType.LARAVEL_ADMIN.value,
            "codeigniter": "CodeIgniter",
            "django": PanelType.DJANGO_ADMIN.value,
            "aspnet": PanelType.ASPNET_ADMIN.value,
        }
        return mapping.get(cms.name.lower(), cms.panel_type)
    lower = path.lower()
    title = (probe.title or (html.title if html else "") or "").lower()
    if "dashboard" in lower or "dashboard" in title:
        return PanelType.DASHBOARD.value
    if any(x in lower for x in ("/manage", "/management", "/control")):
        return PanelType.MANAGEMENT_PORTAL.value
    if html and html.has_password_form:
        if any(x in lower for x in ("/admin", "/backend", "/panel", "/console")):
            return PanelType.GENERIC_ADMIN.value
        return PanelType.GENERIC_LOGIN.value
    if any(x in lower for x in ("/admin", "/backend", "/panel", "/console")):
        return PanelType.GENERIC_ADMIN.value
    return PanelType.UNKNOWN.value
