from __future__ import annotations

import json
from typing import Any, Iterable

from .wordlists import config_dir, load_family_paths, normalize_path

DEFAULT_MAX = 32


def load_prefix_defs() -> dict[str, Any]:
    path = config_dir() / "framework_prefixes.json"
    if not path.is_file():
        return {}
    try:
        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def infer_prefixes(html_paths: Iterable[str] | None) -> list[str]:
    """Only emit well-known prefixes actually observed in HTML/JS, never every combo."""
    found: list[str] = []
    seen: set[str] = set()
    for raw in html_paths or []:
        lower = (raw or "").lower()
        if "/index.php/" in lower or lower.endswith("/index.php"):
            _add(found, seen, "/index.php")
        if lower.startswith("/index/") or "/index/" in lower:
            _add(found, seen, "/index")
    return found


def expand_framework_paths(
    name: str,
    *,
    extra_prefixes: list[str] | None = None,
    extra_suffixes: list[str] | None = None,
    max_paths: int = DEFAULT_MAX,
) -> list[str]:
    key = (name or "").strip().lower()
    defs = load_prefix_defs()
    spec = defs.get(key) if isinstance(defs.get(key), dict) else {}
    prefixes = [str(p) for p in (spec.get("prefixes") or [""])]
    suffixes = [str(s) for s in (spec.get("suffixes") or [])]
    for item in extra_prefixes or []:
        if item not in prefixes:
            prefixes.append(item)
    for item in extra_suffixes or []:
        if item not in suffixes:
            suffixes.append(item)
    family = load_family_paths(key)
    ordered: list[str] = []
    seen: set[str] = set()
    for path in family:
        _push(ordered, seen, path, max_paths)
    for prefix in prefixes:
        for suffix in suffixes:
            if len(ordered) >= max_paths:
                return ordered
            _push(ordered, seen, _join_prefix(prefix, suffix), max_paths)
    return ordered


def _join_prefix(prefix: str, suffix: str) -> str:
    left = (prefix or "").rstrip("/")
    right = suffix if str(suffix).startswith("/") else f"/{suffix}"
    if not left:
        return normalize_path(right)
    if right == "/":
        return normalize_path(left)
    return normalize_path(left + right)


def _push(ordered: list[str], seen: set[str], path: str, limit: int) -> None:
    normalized = normalize_path(path)
    if not normalized or len(ordered) >= limit:
        return
    key = (normalized.rstrip("/") or "/").lower()
    if key in seen:
        return
    seen.add(key)
    ordered.append(normalized)


def _add(bucket: list[str], seen: set[str], value: str) -> None:
    key = value.lower()
    if key in seen:
        return
    seen.add(key)
    bucket.append(value)
