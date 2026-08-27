from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ConfidenceLevel(str, Enum):
    CONFIRMED = "CONFIRMED"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    IGNORE = "IGNORE"


class PanelType(str, Enum):
    WORDPRESS_ADMIN = "WordPress Admin"
    JOOMLA_ADMIN = "Joomla Admin"
    DRUPAL_ADMIN = "Drupal Admin"
    MAGENTO_ADMIN = "Magento Admin"
    PRESTASHOP_ADMIN = "PrestaShop Admin"
    OPENCART_ADMIN = "OpenCart Admin"
    CPANEL = "cPanel"
    PLESK = "Plesk"
    DIRECTADMIN = "DirectAdmin"
    WEBMIN = "Webmin"
    COCKPIT = "Cockpit"
    PHPMYADMIN = "phpMyAdmin"
    ADMINER = "Adminer"
    ROUNDCUBE = "Roundcube/Webmail"
    GRAFANA = "Grafana"
    KIBANA = "Kibana"
    JENKINS = "Jenkins"
    GITLAB = "GitLab"
    PORTAINER = "Portainer"
    HESTIA = "Hestia"
    CYBERPANEL = "CyberPanel"
    ISPCONFIG = "ISPConfig"
    VIRTUALMIN = "Virtualmin"
    AAPANEL = "aaPanel"
    CWP = "CWP"
    GHOST_ADMIN = "Ghost Admin"
    LARAVEL_ADMIN = "Laravel"
    DJANGO_ADMIN = "Django Admin"
    ASPNET_ADMIN = "ASP.NET"
    GENERIC_ADMIN = "Generic Admin"
    GENERIC_LOGIN = "Generic Login"
    MANAGEMENT_PORTAL = "Management Portal"
    DASHBOARD = "Dashboard"
    UNKNOWN = "Unknown Panel"


def confidence_level(score: int) -> ConfidenceLevel:
    if score >= 90:
        return ConfidenceLevel.CONFIRMED
    if score >= 75:
        return ConfidenceLevel.HIGH
    if score >= 55:
        return ConfidenceLevel.MEDIUM
    if score >= 35:
        return ConfidenceLevel.LOW
    return ConfidenceLevel.IGNORE


@dataclass
class Evidence:
    key: str
    message: str
    weight: int


@dataclass
class HostRecord:
    hostname: str
    source: str
    confidence: float = 50.0
    first_seen: str = field(default_factory=utc_now)
    last_seen: str = field(default_factory=utc_now)
    ips: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    wildcard: bool = False
    records: dict[str, list[str]] = field(default_factory=dict)

    def touch(self, source: str, now: Optional[str] = None) -> None:
        stamp = now or utc_now()
        self.last_seen = stamp
        if source and source not in self.sources:
            self.sources.append(source)
            if self.source:
                parts = {s.strip() for s in self.source.split(",") if s.strip()}
                parts.add(source)
                self.source = ", ".join(sorted(parts))
            else:
                self.source = source


@dataclass
class TLSMetadata:
    cn: Optional[str] = None
    san: list[str] = field(default_factory=list)
    issuer: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    fingerprint_sha256: Optional[str] = None


@dataclass
class OutOfScopeRecord:
    hostname: str
    source: str
    reason: str
    url: Optional[str] = None
    location: Optional[str] = None


@dataclass
class ResponseSignature:
    status: Optional[int]
    length_bucket: int
    title: str
    content_type: str
    selected_headers: dict[str, str]
    body_hash: str


@dataclass
class Baseline:
    url: str
    status: Optional[int]
    length: int
    title: str
    content_type: str
    body_hash: str
    signature: Optional[ResponseSignature] = None


@dataclass
class ProbeResult:
    scheme: str
    host: str
    port: int
    url: str
    status: Optional[int] = None
    headers: dict[str, str] = field(default_factory=dict)
    server: str = ""
    content_type: str = ""
    content_length: Optional[int] = None
    location: Optional[str] = None
    title: str = ""
    response_time: float = 0.0
    tls: Optional[TLSMetadata] = None
    body: bytes = b""
    body_text: str = ""
    body_hash: str = ""
    error: Optional[str] = None
    redirect_chain: list[str] = field(default_factory=list)
    signature: Optional[ResponseSignature] = None
    soft_404: bool = False
    http_version: str = ""

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None


@dataclass
class ServiceRecord:
    scheme: str
    host: str
    port: int
    status: Optional[int]
    headers: dict[str, str]
    server: str
    content_type: str
    content_length: Optional[int]
    location: Optional[str]
    title: str
    response_time: float
    tls: Optional[TLSMetadata] = None
    url: str = ""
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass
class PanelFinding:
    url: str
    canonical_url: str
    host: str
    port: int
    scheme: str
    type: str
    status: Optional[int]
    confidence: int
    evidence: list[str] = field(default_factory=list)
    redirect_chain: list[str] = field(default_factory=list)
    cms: str = ""
    server: str = ""
    title: str = ""
    level: str = ConfidenceLevel.IGNORE.value
    waf: str = ""
    soft_404: bool = False
    technology: str = ""
    category: str = "admin_panel"
    discovery_source: str = "wordlist"
    evidence_detail: list[str] = field(default_factory=list)
    status_class: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "canonical_url": self.canonical_url,
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
            "type": self.type,
            "status": self.status,
            "confidence": self.confidence,
            "confidence_level": self.level,
            "evidence": list(self.evidence),
            "evidence_detail": list(self.evidence_detail or self.evidence),
            "redirect_chain": list(self.redirect_chain),
            "cms": self.cms,
            "technology": self.technology or self.cms or "Unknown CMS",
            "category": self.category or "admin_panel",
            "discovery_source": self.discovery_source,
            "status_class": self.status_class,
            "server": self.server,
            "title": self.title,
            "level": self.level,
            "waf": self.waf,
            "soft_404": self.soft_404,
        }


@dataclass
class ScanConfig:
    root: str
    scope_file: Optional[str] = None
    threads: int = 64
    host_concurrency: int = 16
    rate: float = 80.0
    timeout: float = 2.5
    output_dir: str = "results"
    json_stdout: bool = False
    verbose: bool = False
    live: bool = True
    full_ports: bool = False
    resume: bool = False
    ct: bool = True
    wayback: bool = True
    only_admin_hosts: bool = False
    exclude_cdn: bool = False
    exclude: list[str] = field(default_factory=list)
    proxy: Optional[str] = None
    time_limit: float = 0.0
    max_hosts: int = 0
    max_body: int = 24 * 1024
    max_retries: int = 2
    http_client: str = "auto"
    http3: bool = True
    impersonate: str = "chrome"
    framework_detection: bool = True
    favicon_fingerprint: bool = True
    search_discovery: bool = False
    js_discovery: bool = True
    scan_history: bool = True
    js_max_files: int = 8
    js_max_candidates: int = 40
    discovery_depth: int = 1
    confidence_file: Optional[str] = None
    compare_path: Optional[str] = None


@dataclass
class ScanResult:
    root: str
    started: str
    finished: str = ""
    hosts: list[HostRecord] = field(default_factory=list)
    out_of_scope: list[OutOfScopeRecord] = field(default_factory=list)
    services: list[ServiceRecord] = field(default_factory=list)
    findings: list[PanelFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    wildcard_detected: bool = False
    wildcard_ips: list[str] = field(default_factory=list)
    axfr_success: bool = False
