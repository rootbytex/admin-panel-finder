from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from .constants import EMBEDDED_SUBDOMAINS, GENERIC_ADMIN_PATHS


def project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def config_dir() -> Path:
    return project_root() / "config"


def wordlist_dir() -> Path:
    return project_root() / "wordlists"


def _read_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    lines: list[str] = []
    with path.open(encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            lines.append(line)
    return lines


def normalize_subdomain_label(label: str) -> str:
    value = (label or "").strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/")[0].split(":")[0]
    if value.endswith("."):
        value = value[:-1]
    return value


def load_subdomain_wordlist(extra_path: str | None = None) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for item in EMBEDDED_SUBDOMAINS:
        normalized = normalize_subdomain_label(item)
        if normalized and normalized not in seen:
            seen.add(normalized)
            names.append(normalized)
    for item in _read_lines(wordlist_dir() / "subdomains.txt"):
        normalized = normalize_subdomain_label(item)
        if normalized and normalized not in seen:
            seen.add(normalized)
            names.append(normalized)
    if extra_path:
        for item in _read_lines(Path(extra_path)):
            normalized = normalize_subdomain_label(item)
            if normalized and normalized not in seen:
                seen.add(normalized)
                names.append(normalized)
    return names


def normalize_path(path: str) -> str:
    value = (path or "").strip()
    if not value:
        return ""
    if value.startswith("http://") or value.startswith("https://"):
        from urllib.parse import urlparse

        parsed = urlparse(value)
        value = parsed.path or "/"
    if not value.startswith("/"):
        value = "/" + value
    if value != "/" and value.endswith("/") and not value.endswith(".php/"):
        # keep trailing slash variants as distinct until canonical_url
        pass
    return value


def load_admin_paths(extra_path: str | None = None) -> list[str]:
    paths: list[str] = []
    seen: set[str] = set()
    for item in GENERIC_ADMIN_PATHS:
        normalized = normalize_path(item)
        key = (normalized.rstrip("/") or "/").lower()
        if key not in seen:
            seen.add(key)
            paths.append(normalized)
    for item in _read_lines(wordlist_dir() / "admin_paths.txt"):
        normalized = normalize_path(item)
        key = (normalized.rstrip("/") or "/").lower()
        if normalized and key not in seen:
            seen.add(key)
            paths.append(normalized)
    if extra_path:
        for item in _read_lines(Path(extra_path)):
            normalized = normalize_path(item)
            key = (normalized.rstrip("/") or "/").lower()
            if normalized and key not in seen:
                seen.add(key)
                paths.append(normalized)
    return paths


@lru_cache(maxsize=8)
def load_json_config(name: str) -> dict[str, Any]:
    path = config_dir() / name
    if not path.is_file():
        return {}
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, dict):
        return data
    return {}


def load_fingerprints() -> dict[str, Any]:
    return load_json_config("fingerprints.json")


def load_cms() -> dict[str, Any]:
    return load_json_config("cms.json")


def load_panels() -> dict[str, Any]:
    return load_json_config("panels.json")


def merged_fingerprint_defs() -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for blob in (load_cms(), load_panels(), load_fingerprints()):
        for key, value in blob.items():
            if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
                merged[key] = {**merged[key], **value}
                if "patterns" in merged[key] and "patterns" in value:
                    # keep both pattern lists
                    left = merged[key].get("patterns") or []
                    right = value.get("patterns") or []
                    if left != right:
                        merged[key]["patterns"] = list(left) + [
                            p for p in right if p not in left
                        ]
            else:
                merged[key] = value
    return merged
