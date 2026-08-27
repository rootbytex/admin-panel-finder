from __future__ import annotations

from typing import Optional

from .models import ProbeResult

STATUS_LABELS = {
    200: "candidate",
    201: "candidate",
    204: "candidate",
    401: "auth_required",
    403: "protected_panel",
    404: "not_found",
    410: "not_found",
    301: "redirect_candidate",
    302: "redirect_candidate",
    303: "redirect_candidate",
    307: "redirect_candidate",
    308: "redirect_candidate",
}


def classify_http_status(status: Optional[int]) -> str:
    if status is None:
        return "unknown"
    if status in STATUS_LABELS:
        return STATUS_LABELS[status]
    if 300 <= status < 400:
        return "redirect_candidate"
    if status == 401:
        return "auth_required"
    if status == 403:
        return "protected_panel"
    if 200 <= status < 300:
        return "candidate"
    return "other"


def status_title(status: Optional[int]) -> str:
    kind = classify_http_status(status)
    return {
        "protected_panel": "Potential Protected Panel",
        "auth_required": "Authentication Protected",
        "candidate": "Candidate / Confirmed",
        "redirect_candidate": "Redirect Candidate",
        "not_found": "Not Found / Continue Discovery",
    }.get(kind, kind)


def fingerprint_403(probe: ProbeResult) -> list[str]:
    notes: list[str] = []
    if probe.status != 403:
        return notes
    notes.append("http_403")
    if probe.title:
        notes.append(f"title:{probe.title[:80]}")
    if probe.server:
        notes.append(f"server:{probe.server[:80]}")
    if probe.location:
        notes.append(f"redirect:{probe.location[:120]}")
    if probe.body_hash:
        notes.append(f"body:{probe.body_hash[:16]}")
    www = ""
    for key, value in (probe.headers or {}).items():
        if str(key).lower() in {"www-authenticate", "x-powered-by", "x-generator"}:
            notes.append(f"header:{key}={str(value)[:80]}")
            www = www or str(value)
    return notes
