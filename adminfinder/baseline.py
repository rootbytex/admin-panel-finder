from __future__ import annotations

import random
import string

from .models import Baseline, ProbeResult
from .util import similar_length

# HTTP 200 with a "not found" title is not a real page.
ERROR_404_TITLE_TOKENS = (
    "404",
    "not found",
    "page not found",
    "file not found",
    "does not exist",
    "doesn't exist",
    "bulunamad",
    "sayfa yok",
    "не найден",
    "не найдена",
    "страница не найдена",
    "ошибка 404",
    "nicht gefunden",
    "no encontrado",
    "n'existe pas",
    "pagina non trovata",
)


def looks_like_404_title(title: str | None) -> bool:
    lower = (title or "").strip().lower()
    if not lower:
        return False
    return any(token in lower for token in ERROR_404_TITLE_TOKENS)


class Soft404Detector:
    def build_path(self) -> str:
        token = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(10))
        return f"/__aegis_not_found_{token}"

    def from_probe(self, probe: ProbeResult) -> Baseline:
        return Baseline(
            url=probe.url,
            status=probe.status,
            length=len(probe.body) if probe.body is not None else (probe.content_length or 0),
            title=probe.title or "",
            content_type=(probe.content_type or "").split(";")[0].strip().lower(),
            body_hash=probe.body_hash,
            signature=probe.signature,
        )

    def is_soft_404(self, probe: ProbeResult, baseline: Baseline | None) -> bool:
        if baseline is None or probe.status is None:
            return False
        if probe.status in (301, 302, 303, 307, 308):
            return False
        if probe.status in (401, 403):
            return (
                baseline.status == probe.status
                and bool(probe.body_hash)
                and probe.body_hash == baseline.body_hash
            )
        if probe.body_hash and baseline.body_hash and probe.body_hash == baseline.body_hash:
            if probe.status == baseline.status or (
                probe.status == 200 and baseline.status in (200, 404, 410)
            ):
                return True
        if probe.status != baseline.status:
            return False
        probe_title = (probe.title or "").strip().lower()
        base_title = (baseline.title or "").strip().lower()
        same_title = bool(probe_title) and probe_title == base_title
        close_len = similar_length(len(probe.body or b""), baseline.length)
        if probe.status == 200:
            if same_title:
                return True
            if looks_like_404_title(probe.title) and looks_like_404_title(baseline.title):
                return True
            return False
        if probe.status in (404, 410):
            return same_title or close_len
        return same_title and close_len


def is_custom_404(baseline: Baseline | None) -> bool:
    if baseline is None:
        return False
    if looks_like_404_title(baseline.title):
        return True
    return baseline.status == 200
