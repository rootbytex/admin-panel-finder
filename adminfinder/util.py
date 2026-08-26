from __future__ import annotations

import hashlib
import re
from typing import Optional
from urllib.parse import unquote, urljoin, urlparse, urlunparse


DEFAULT_PORTS = {"http": 80, "https": 443}

SELECTED_HEADER_KEYS = (
    "server",
    "x-powered-by",
    "x-generator",
    "x-jenkins",
    "x-hudson",
    "www-authenticate",
    "x-panel",
    "x-redirect-by",
    "link",
    "x-drupal-cache",
    "x-generator",
    "x-litespeed-cache",
    "set-cookie",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data or b"").hexdigest()


def sha256_text(data: str) -> str:
    return sha256_bytes((data or "").encode("utf-8", errors="replace"))


def decode_body(body: bytes, content_type: str = "") -> str:
    charset = "utf-8"
    match = re.search(r"charset=([^\s;]+)", content_type or "", re.I)
    if match:
        charset = match.group(1).strip("\"'")
    try:
        return (body or b"").decode(charset, errors="replace")
    except LookupError:
        return (body or b"").decode("utf-8", errors="replace")


def length_bucket(length: int, size: int = 64) -> int:
    if length <= 0:
        return 0
    return (int(length) // size) * size


def similar_length(a: int, b: int, ratio: float = 0.08, abs_delta: int = 96) -> bool:
    if a == b:
        return True
    return abs(a - b) <= max(abs_delta, int(max(a, b) * ratio))


def extract_title(html: str) -> str:
    if not html:
        return ""
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    if not match:
        return ""
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title[:200]


def origin_url(scheme: str, host: str, port: int) -> str:
    if is_default_port(scheme, port):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def is_default_port(scheme: str, port: int) -> bool:
    return DEFAULT_PORTS.get(scheme.lower()) == int(port)


def canonical_url(url: str) -> str:
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return url
    port = parsed.port
    if port and not is_default_port(scheme, port):
        netloc = f"{host}:{port}"
    else:
        netloc = host
    path = unquote(parsed.path or "/")
    path = re.sub(r"/{2,}", "/", path)
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    path = path.lower() or "/"
    return urlunparse((scheme, netloc, path, "", "", ""))


def scan_key(url: str) -> str:
    """Identity for skip-duplicate HTTP GETs: same host+path is scanned once."""
    return canonical_url(url)


def join_url(base: str, location: str) -> str:
    return urljoin(base, (location or "").strip())


def hostname_from_url(url: str) -> Optional[str]:
    try:
        host = urlparse(url).hostname
    except ValueError:
        return None
    if not host:
        return None
    return host.lower().rstrip(".")


def port_from_url(url: str, default: Optional[int] = None) -> int:
    parsed = urlparse(url)
    if parsed.port:
        return parsed.port
    if parsed.scheme == "https":
        return 443
    if parsed.scheme == "http":
        return 80
    return default or 80


def scheme_from_url(url: str) -> str:
    return (urlparse(url).scheme or "http").lower()


def selected_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    for key in SELECTED_HEADER_KEYS:
        if key in lowered:
            out[key] = lowered[key][:300]
    return out


def header_get(headers: dict[str, str], name: str) -> str:
    target = name.lower()
    for key, value in (headers or {}).items():
        if str(key).lower() == target:
            return str(value)
    return ""
