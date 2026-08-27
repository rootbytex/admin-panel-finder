from __future__ import annotations

import json
import os
from typing import Any

from .models import PanelFinding
from .util import canonical_url


def finding_snapshot(item: PanelFinding | dict[str, Any]) -> dict[str, Any]:
    if isinstance(item, PanelFinding):
        data = item.to_dict()
    else:
        data = dict(item)
    url = canonical_url(str(data.get("canonical_url") or data.get("url") or ""))
    return {
        "url": url or str(data.get("url") or ""),
        "status": data.get("status"),
        "type": data.get("type"),
        "technology": data.get("technology") or data.get("cms") or "",
        "confidence": data.get("confidence"),
        "confidence_level": data.get("confidence_level") or data.get("level") or "",
        "evidence": list(data.get("evidence") or []),
    }


def load_findings(path: str) -> list[dict[str, Any]]:
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return []
    if isinstance(data, dict):
        items = data.get("findings") or data.get("panels") or data.get("items") or []
    else:
        items = data
    if not isinstance(items, list):
        return []
    return [finding_snapshot(item) for item in items if isinstance(item, dict)]


def compare_scans(
    previous: list[dict[str, Any]],
    current: list[PanelFinding] | list[dict[str, Any]],
) -> dict[str, Any]:
    old_map = {_key(item): item for item in previous}
    new_items = [finding_snapshot(item) for item in current]
    new_map = {_key(item): item for item in new_items}
    added: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []
    for key, item in new_map.items():
        prior = old_map.get(key)
        if prior is None:
            added.append({"change": "NEW", **item})
            continue
        if str(prior.get("status")) != str(item.get("status")):
            changed.append(
                {
                    "change": "CHANGED",
                    "url": item["url"],
                    "from_status": prior.get("status"),
                    "to_status": item.get("status"),
                    "previous": prior,
                    "current": item,
                }
            )
        else:
            unchanged.append(item)
    for key, item in old_map.items():
        if key not in new_map:
            removed.append({"change": "REMOVED", **item})
    return {
        "new": added,
        "changed": changed,
        "removed": removed,
        "unchanged": unchanged,
        "counts": {
            "new": len(added),
            "changed": len(changed),
            "removed": len(removed),
            "unchanged": len(unchanged),
        },
    }


def previous_json_path(output_dir: str) -> str:
    return os.path.join(output_dir, "admin_panels.json")


def write_comparison(output_dir: str, comparison: dict[str, Any]) -> str:
    path = os.path.join(output_dir, "scan_comparison.json")
    os.makedirs(output_dir, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(comparison, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    return path


def _key(item: dict[str, Any]) -> str:
    return canonical_url(str(item.get("url") or "")) or str(item.get("url") or "")
