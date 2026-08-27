"""Two-pass / hierarchical admin-login path expansion.

Pass 1 probes directory seeds + wordlists + framework prefixes.
Pass 2 takes meaningful 200/401/403 bases and appends bounded admin/login suffixes.
Never generates an unbounded cartesian product.
"""

from __future__ import annotations

from .framework_paths import expand_framework_paths, infer_prefixes, load_prefix_defs
from .wordlists import normalize_path

DIRECTORY_SEEDS = (
    "/index",
    "/index/page",
    "/page",
    "/login",
    "/admin",
    "/dashboard",
    "/home",
    "/app",
    "/site",
    "/cms",
    "/backend",
    "/panel",
)

CHILD_SUFFIXES = (
    "/admin",
    "/login",
    "/administrator",
    "/dashboard",
    "/panel",
    "/backend",
    "/auth/login",
)

DEFAULT_PREFIXES = ("/index.php", "/index")
DEFAULT_SUFFIXES = ("/admin", "/login", "/administrator", "/dashboard")

LEAF_SEGMENTS = frozenset(
    {
        "admin",
        "login",
        "signin",
        "sign_in",
        "administrator",
        "dashboard",
        "panel",
        "backend",
        "console",
        "wp-admin",
        "wp-login.php",
        "xmlrpc.php",
    }
)

SOURCE_ALIASES = {
    "wordlist": "wordlist",
    "smart_path": "smart_path",
    "html": "html",
    "javascript": "javascript",
    "js": "javascript",
    "search": "search",
    "framework": "framework",
    "cms": "framework",
    "discovery": "html",
    "wayback": "wordlist",
    "robots": "html",
    "sitemap": "html",
}

MAX_SMART_DEFAULT = 48
MAX_DEPTH_DEFAULT = 1


def canonical_source(value: str | None) -> str:
    key = (value or "wordlist").strip().lower()
    return SOURCE_ALIASES.get(key, key if key in SOURCE_ALIASES.values() else "wordlist")


def directory_seeds() -> list[str]:
    return [normalize_path(item) for item in DIRECTORY_SEEDS]


def path_key(path: str) -> str:
    return (normalize_path(path).rstrip("/") or "/").lower()


def segment_count(path: str) -> int:
    return len([part for part in normalize_path(path).split("/") if part])


def is_leaf_admin_path(path: str) -> bool:
    """True when the last segment is already an admin/login candidate."""
    last = (normalize_path(path).rstrip("/") or "/").rsplit("/", 1)[-1].lower()
    if last in LEAF_SEGMENTS:
        return True
    if "login" in last or last.endswith("admin"):
        return True
    return False


def is_expandable_base(path: str, *, status: int | None, soft_404: bool) -> bool:
    if soft_404:
        return False
    if status not in (200, 201, 204):
        return False
    normalized = normalize_path(path)
    if not normalized or normalized == "/":
        return False
    if is_leaf_admin_path(normalized):
        return False
    last = normalized.rstrip("/").rsplit("/", 1)[-1]
    if "." in last and not last.lower().endswith(".php"):
        return False
    return segment_count(normalized) <= 6


def join_child(base: str, suffix: str) -> str:
    left = normalize_path(base).rstrip("/")
    right = suffix if str(suffix).startswith("/") else f"/{suffix}"
    if not left:
        return normalize_path(right)
    return normalize_path(left + right)


def children_for(
    base: str,
    *,
    suffixes: tuple[str, ...] | None = None,
    max_depth: int = MAX_DEPTH_DEFAULT,
) -> list[str]:
    normalized = normalize_path(base)
    depth = segment_count(normalized)
    if depth >= 6 or max_depth < 1:
        return []
    wanted = suffixes or CHILD_SUFFIXES
    ordered: list[str] = []
    seen: set[str] = set()
    for suffix in wanted:
        child = join_child(normalized, suffix)
        if segment_count(child) > depth + 2:
            continue
        key = path_key(child)
        if key in seen or key == path_key(normalized):
            continue
        seen.add(key)
        ordered.append(child)
    return ordered


def expand_from_bases(
    bases: list[str],
    *,
    already: set[str] | None = None,
    max_candidates: int = MAX_SMART_DEFAULT,
    max_depth: int = MAX_DEPTH_DEFAULT,
    suffixes: tuple[str, ...] | None = None,
) -> list[str]:
    known = set(already or set())
    out: list[str] = []
    for base in bases:
        if len(out) >= max_candidates:
            break
        for child in children_for(base, suffixes=suffixes, max_depth=max_depth):
            key = path_key(child)
            if key in known:
                continue
            known.add(key)
            out.append(child)
            if len(out) >= max_candidates:
                break
    return out


def framework_prefix_paths(
    cms_name: str | None = None,
    html_paths: list[str] | None = None,
    *,
    max_paths: int = 32,
) -> list[str]:
    """Always try /index.php/admin and /index/login even when /admin is 404.

    CMS/framework fingerprint only changes priority, not whether they run.
    """
    observed = infer_prefixes(html_paths)
    prefixes = list(DEFAULT_PREFIXES)
    for item in observed:
        if item not in prefixes:
            prefixes.insert(0, item)
    name = (cms_name or "").strip().lower()
    defs = load_prefix_defs()
    if name and isinstance(defs.get(name), dict):
        extra = [str(p) for p in (defs[name].get("prefixes") or []) if p]
        for item in reversed(extra):
            if item and item not in prefixes:
                prefixes.insert(0, item)
    ordered: list[str] = []
    seen: set[str] = set()
    if name:
        for path in expand_framework_paths(name, extra_prefixes=prefixes, max_paths=max_paths):
            key = path_key(path)
            if key in seen:
                continue
            seen.add(key)
            ordered.append(path)
    for prefix in prefixes:
        for suffix in DEFAULT_SUFFIXES:
            if len(ordered) >= max_paths:
                return ordered
            joined = join_child(prefix, suffix) if prefix else normalize_path(suffix)
            key = path_key(joined)
            if key in seen:
                continue
            seen.add(key)
            ordered.append(joined)
    return ordered
