from __future__ import annotations

from dataclasses import dataclass, field

from .constants import CMS_PATHS
from .fingerprint import FingerprintEngine, FingerprintHit
from .html_analyzer import HTMLAnalysis
from .models import ProbeResult
from .wordlists import merged_fingerprint_defs


PLATFORM_PORTS: dict[str, tuple[int, ...]] = {
    "cpanel": (2082, 2083, 2086, 2087, 2095, 2096),
    "plesk": (8443, 8880),
    "directadmin": (2222,),
    "webmin": (10000, 10001),
    "virtualmin": (10000,),
    "ispconfig": (8080, 8081),
    "cyberpanel": (8090,),
    "hestia": (8083,),
    "vesta": (8083,),
    "cwp": (2030, 2031),
    "aapanel": (7800, 8888),
    "litespeed": (7080,),
    "interworx": (2443,),
    "froxlor": (8080,),
    "webuzo": (2004, 2002),
    "ispmanager": (1500,),
    "keyhelp": (5000,),
    "cockpit": (9090,),
    "portainer": (9000, 9443),
    "grafana": (3000,),
    "kibana": (5601,),
    "jenkins": (8080,),
}


@dataclass
class CMSResult:
    name: str = ""
    label: str = ""
    panel_type: str = ""
    confidence: int = 0
    hits: list[FingerprintHit] = field(default_factory=list)
    admin_paths: list[str] = field(default_factory=list)
    extra_ports: list[int] = field(default_factory=list)


class CMSDetector:
    def __init__(self, engine: FingerprintEngine | None = None) -> None:
        self.engine = engine or FingerprintEngine(merged_fingerprint_defs())

    def detect(
        self,
        probe: ProbeResult,
        html: HTMLAnalysis | None = None,
        favicon_hash: str | None = None,
        asset_paths: list[str] | None = None,
    ) -> CMSResult:
        hits = self.engine.evaluate(
            probe,
            html=html,
            favicon_hash=favicon_hash,
            asset_paths=asset_paths,
        )
        if not hits:
            return CMSResult()
        top = hits[0]
        paths = list(CMS_PATHS.get(top.name.lower(), ()))
        spec = self.engine.defs.get(top.name, {})
        if isinstance(spec, dict):
            for extra in spec.get("admin_paths") or []:
                if extra not in paths:
                    paths.append(extra)
        ports = list(PLATFORM_PORTS.get(top.name.lower(), ()))
        if isinstance(spec, dict):
            for extra in spec.get("ports") or []:
                try:
                    ports.append(int(extra))
                except (TypeError, ValueError):
                    continue
        return CMSResult(
            name=top.name,
            label=top.label,
            panel_type=top.panel_type,
            confidence=top.score,
            hits=hits,
            admin_paths=paths,
            extra_ports=ports,
        )

    def adaptive_paths(self, cms: CMSResult, generic: list[str]) -> list[str]:
        ordered: list[str] = []
        seen: set[str] = set()
        for path in list(cms.admin_paths) + list(generic):
            key = path.rstrip("/") or "/"
            if key in seen:
                continue
            seen.add(key)
            ordered.append(path)
        return ordered
