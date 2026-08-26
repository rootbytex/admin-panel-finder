from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .html_analyzer import HTMLAnalysis
from .models import ProbeResult
from .util import header_get
from .wordlists import merged_fingerprint_defs


@dataclass
class FingerprintHit:
    name: str
    label: str
    panel_type: str
    score: int
    matches: list[str] = field(default_factory=list)
    negative: list[str] = field(default_factory=list)


class FingerprintEngine:
    def __init__(self, defs: dict[str, Any] | None = None) -> None:
        self.defs = defs if defs is not None else merged_fingerprint_defs()

    def evaluate(
        self,
        probe: ProbeResult,
        html: HTMLAnalysis | None = None,
        extra_text: str = "",
        favicon_hash: str | None = None,
        asset_paths: list[str] | None = None,
    ) -> list[FingerprintHit]:
        hits: list[FingerprintHit] = []
        body = (probe.body_text or "") + " " + extra_text
        headers = probe.headers or {}
        title = (probe.title or (html.title if html else "") or "")
        generator = html.generator if html else ""
        paths = asset_paths or []
        if html:
            paths = paths + html.scripts + html.stylesheets + html.links
        for name, spec in self.defs.items():
            if not isinstance(spec, dict):
                continue
            hit = self._eval_one(
                name,
                spec,
                probe=probe,
                body=body,
                headers=headers,
                title=title,
                generator=generator,
                paths=paths,
                favicon_hash=favicon_hash,
            )
            if hit is not None:
                hits.append(hit)
        hits.sort(key=lambda h: h.score, reverse=True)
        return hits

    def _eval_one(
        self,
        name: str,
        spec: dict[str, Any],
        probe: ProbeResult,
        body: str,
        headers: dict[str, str],
        title: str,
        generator: str,
        paths: list[str],
        favicon_hash: str | None,
    ) -> FingerprintHit | None:
        matches: list[str] = []
        score = 0
        independent = 0
        for pattern in spec.get("patterns") or []:
            weight = int(pattern.get("weight") or 10)
            kind = (pattern.get("kind") or "html").lower()
            matched, detail = self._match_pattern(
                kind, pattern, probe, body, headers, title, generator, paths, favicon_hash
            )
            if matched:
                matches.append(detail)
                score += weight
                independent += 1
        negatives: list[str] = []
        for pattern in spec.get("negative_patterns") or []:
            kind = (pattern.get("kind") or "html").lower()
            matched, detail = self._match_pattern(
                kind, pattern, probe, body, headers, title, generator, paths, favicon_hash
            )
            if matched:
                negatives.append(detail)
                score -= int(pattern.get("weight") or 15)
        if not matches:
            return None
        if independent <= 1:
            score = min(score, 18)
        return FingerprintHit(
            name=name,
            label=str(spec.get("label") or name),
            panel_type=str(spec.get("panel_type") or spec.get("label") or name),
            score=max(score, 0),
            matches=matches,
            negative=negatives,
        )

    def _match_pattern(
        self,
        kind: str,
        pattern: dict[str, Any],
        probe: ProbeResult,
        body: str,
        headers: dict[str, str],
        title: str,
        generator: str,
        paths: list[str],
        favicon_hash: str | None,
    ) -> tuple[bool, str]:
        regex = pattern.get("regex")
        value = str(pattern.get("value") or "")
        flags = re.I
        if kind in ("html", "body", "meta"):
            hay = f"{generator} {body}" if kind == "meta" else body
            if regex:
                if re.search(regex, hay or "", flags):
                    return True, f"{kind}~{regex}"
                return False, ""
            if value and value.lower() in (hay or "").lower():
                return True, f"{kind} contains {value}"
            return False, ""
        if kind == "header":
            key = str(pattern.get("key") or "")
            hay = header_get(headers, key) if key else " ".join(f"{k}:{v}" for k, v in headers.items())
            if regex and re.search(regex, hay, flags):
                return True, f"header {key or '*'}~{regex}"
            if value and value.lower() in hay.lower():
                return True, f"header {key} contains {value}"
            return False, ""
        if kind == "title":
            hay = title
        elif kind == "generator":
            hay = generator
        elif kind == "path":
            blob = " ".join(paths) + " " + (probe.url or "")
            if value and value.lower() in blob.lower():
                return True, f"path {value}"
            hay = blob
        elif kind == "favicon":
            expected = (pattern.get("sha256") or value or "").lower()
            if favicon_hash and expected and favicon_hash.lower() == expected:
                return True, f"favicon {expected[:12]}"
            return False, ""
        elif kind == "status":
            want = pattern.get("value")
            return (probe.status == want, f"status {want}" if probe.status == want else "")
        elif kind == "cookie":
            hay = header_get(headers, "set-cookie")
        else:
            hay = body
        if regex:
            if re.search(regex, hay or "", flags):
                return True, f"{kind}~{regex}"
            return False, ""
        if value and value.lower() in (hay or "").lower():
            return True, f"{kind} contains {value}"
        return False, ""
