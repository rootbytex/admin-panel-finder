"""Persistent scan settings for the TUI (komut ayarlari)."""

from __future__ import annotations

import json
import os
from typing import Any

from .wordlists import config_dir

SETTINGS_NAME = "user_settings.json"

DEFAULTS: dict[str, Any] = {
    "threads": 64,
    "host_concurrency": 16,
    "rate": 80.0,
    "timeout": 2.5,
    "output": "results",
    "verbose": False,
    "quiet": False,
    "full_ports": False,
    "resume": False,
    "only_admin_hosts": False,
    "exclude_cdn": False,
    "exclude": [],
    "proxy": "",
    "time_limit": 0.0,
    "max_hosts": 0,
    "ct": True,
    "wayback": True,
    "scope_file": "",
    "language": "tr",
    "framework_detection": True,
    "favicon_fingerprint": True,
    "search_discovery": False,
    "js_discovery": True,
    "scan_history": True,
    "confidence_file": "",
    "compare_path": "",
}

_CLI_TO_KEY: dict[str, str] = {
    "--threads": "threads",
    "--host-concurrency": "host_concurrency",
    "--rate": "rate",
    "--timeout": "timeout",
    "--output": "output",
    "--verbose": "verbose",
    "-v": "verbose",
    "--quiet": "quiet",
    "-q": "quiet",
    "--full-ports": "full_ports",
    "--resume": "resume",
    "--only-admin-hosts": "only_admin_hosts",
    "--exclude-cdn": "exclude_cdn",
    "--exclude": "exclude",
    "--proxy": "proxy",
    "--time-limit": "time_limit",
    "--max-hosts": "max_hosts",
    "--no-ct": "ct",
    "--no-wayback": "wayback",
    "--scope": "scope_file",
    "--language": "language",
    "--framework-detection": "framework_detection",
    "--no-framework-detection": "framework_detection",
    "--favicon-fingerprint": "favicon_fingerprint",
    "--no-favicon-fingerprint": "favicon_fingerprint",
    "--search-discovery": "search_discovery",
    "--no-search-discovery": "search_discovery",
    "--js-discovery": "js_discovery",
    "--no-js-discovery": "js_discovery",
    "--scan-history": "scan_history",
    "--no-scan-history": "scan_history",
    "--compare": "compare_path",
    "--confidence": "confidence_file",
    "--rate-limit": "rate",
}

SPEED_PROFILES: dict[str, dict[str, Any]] = {
    "normal": {"threads": 64, "host_concurrency": 16, "rate": 80.0, "timeout": 2.5},
    "hizli": {"threads": 96, "host_concurrency": 24, "rate": 120.0, "timeout": 2.0},
    "dikkatli": {"threads": 16, "host_concurrency": 4, "rate": 20.0, "timeout": 5.0},
}
_PROFILE_ORDER = ("normal", "hizli", "dikkatli")

SIMPLE_SPECS: tuple[dict[str, Any], ...] = (
    {"key": "_speed", "label": "hiz", "label_key": "label.speed", "kind": "profile", "hint": "normal / hizli / dikkatli", "hint_key": "hint.speed"},
    {"key": "language", "label": "dil", "label_key": "label.language", "kind": "lang", "hint": "tr / en", "hint_key": "hint.language"},
    {"key": "verbose", "label": "detayli log", "label_key": "label.verbose", "kind": "bool", "hint": "her HTTP istegini yaz", "hint_key": "hint.verbose"},
    {"key": "resume", "label": "kalan yerden", "label_key": "label.resume", "kind": "bool", "hint": "biten hostlari atla", "hint_key": "hint.resume"},
    {"key": "only_admin_hosts", "label": "sadece admin host", "label_key": "label.only_admin", "kind": "bool", "hint": "apex/www + admin*", "hint_key": "hint.only_admin"},
    {"key": "exclude_cdn", "label": "cdn atla", "label_key": "label.exclude_cdn", "kind": "bool", "hint": "cdn/static/img", "hint_key": "hint.exclude_cdn"},
    {"key": "search_discovery", "label": "search-discovery", "kind": "bool", "hint": "aday URL (kapsam ici)"},
    {"key": "js_discovery", "label": "js-discovery", "kind": "bool", "hint": "HTML/JS path kesfi"},
)

SPECS: tuple[dict[str, Any], ...] = (
    {"key": "threads", "label": "threads", "kind": "int", "cli": "--threads", "hint": "is parcacigi sayisi"},
    {"key": "host_concurrency", "label": "host-concurrency", "kind": "int", "cli": "--host-concurrency", "hint": "host basi paralel HTTP"},
    {"key": "rate", "label": "rate", "kind": "float", "cli": "--rate", "hint": "saniye basi istek"},
    {"key": "timeout", "label": "timeout", "kind": "float", "cli": "--timeout", "hint": "TCP/HTTP saniye"},
    {"key": "quiet", "label": "quiet", "kind": "bool", "cli": "-q", "hint": "canli satirlari gizle"},
    {"key": "full_ports", "label": "full-ports", "kind": "bool", "cli": "--full-ports", "hint": "ekstra portlar (Grafana/Jenkins)"},
    {"key": "ct", "label": "crt.sh", "kind": "bool", "cli": "--no-ct", "hint": "sertifika seffafligi"},
    {"key": "wayback", "label": "wayback", "kind": "bool", "cli": "--no-wayback", "hint": "Wayback path kesfi"},
    {"key": "framework_detection", "label": "framework-detection", "kind": "bool", "cli": "--framework-detection", "hint": "CMS/framework path"},
    {"key": "favicon_fingerprint", "label": "favicon-fingerprint", "kind": "bool", "cli": "--favicon-fingerprint", "hint": "favicon hash eslesmesi"},
    {"key": "scan_history", "label": "scan-history", "kind": "bool", "cli": "--scan-history", "hint": "NEW/CHANGED/REMOVED"},
    {"key": "confidence_file", "label": "confidence", "kind": "str", "cli": "--confidence", "hint": "skor JSON"},
    {"key": "proxy", "label": "proxy", "kind": "str", "cli": "--proxy", "hint": "http://127.0.0.1:8080"},
    {"key": "time_limit", "label": "time-limit", "kind": "float", "cli": "--time-limit", "hint": "0 = limitsiz"},
    {"key": "max_hosts", "label": "max-hosts", "kind": "int", "cli": "--max-hosts", "hint": "0 = hepsi"},
    {"key": "exclude", "label": "exclude", "kind": "list", "cli": "--exclude", "hint": "blog,dev,test"},
    {"key": "scope_file", "label": "scope dosyasi", "kind": "str", "cli": "--scope", "hint": "scope.txt yolu"},
    {"key": "output", "label": "output klasoru", "kind": "str", "cli": "--output", "hint": "rapor kok klasoru"},
)


def language_initialized(path: str | None = None) -> bool:
    target = path or settings_path()
    if not os.path.isfile(target):
        return False
    try:
        with open(target, encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(raw, dict) and "language" in raw


def cycle_language(args: Any) -> str:
    from .i18n import set_language

    current = str(getattr(args, "language", "tr") or "tr").lower()
    nxt = "en" if current == "tr" else "tr"
    setattr(args, "language", set_language(nxt))
    return nxt


def settings_path() -> str:
    return str(config_dir() / SETTINGS_NAME)


def spec_label(spec: dict[str, Any]) -> str:
    from .i18n import t

    key = spec.get("label_key")
    return t(str(key)) if key else str(spec["label"])


def spec_hint(spec: dict[str, Any]) -> str:
    from .i18n import t

    key = spec.get("hint_key")
    return t(str(key)) if key else str(spec.get("hint") or "")


def _onoff(value: Any) -> str:
    from .i18n import t

    return t("on") if bool(value) else t("off")


def _spec_kind(key: str) -> str:
    for spec in SIMPLE_SPECS + SPECS:
        if spec["key"] == key:
            return str(spec["kind"])
    return "str"


def detect_speed_profile(args: Any) -> str:
    data = snapshot(args)
    for name, vals in SPEED_PROFILES.items():
        match = True
        for key, want in vals.items():
            got = data[key]
            if isinstance(want, float) or isinstance(got, float):
                if float(got) != float(want):
                    match = False
                    break
            elif int(got) != int(want):
                match = False
                break
        if match:
            return name
    return "ozel"


def apply_speed_profile(args: Any, name: str) -> None:
    vals = SPEED_PROFILES.get(name) or SPEED_PROFILES["normal"]
    for key, value in vals.items():
        setattr(args, key, value)


def cycle_speed_profile(args: Any) -> str:
    current = detect_speed_profile(args)
    if current not in _PROFILE_ORDER:
        nxt = "normal"
    else:
        nxt = _PROFILE_ORDER[(_PROFILE_ORDER.index(current) + 1) % len(_PROFILE_ORDER)]
    apply_speed_profile(args, nxt)
    return nxt


def format_value(key: str, value: Any) -> str:
    if key == "_speed":
        return str(value)
    if key == "language":
        return str(value or "tr")
    kind = _spec_kind(key)
    if kind == "bool":
        return _onoff(value)
    if kind == "list":
        items = [str(item).strip() for item in (value or []) if str(item).strip()]
        from .i18n import t

        return ",".join(items) if items else t("none")
    if key in {"proxy", "scope_file", "output"}:
        from .i18n import t

        text = str(value or "").strip()
        return text if text else (t("none") if key != "output" else "results")
    if kind == "float":
        try:
            number = float(value)
        except (TypeError, ValueError):
            number = float(DEFAULTS[key])
        if number == int(number):
            return str(int(number))
        return f"{number:g}"
    return str(value)


def snapshot(args: Any) -> dict[str, Any]:
    exclude = getattr(args, "exclude", None) or []
    if isinstance(exclude, str):
        exclude = [part.strip() for part in exclude.split(",") if part.strip()]
    else:
        exclude = [str(part).strip() for part in exclude if str(part).strip()]
    return {
        "threads": int(getattr(args, "threads", DEFAULTS["threads"])),
        "host_concurrency": int(getattr(args, "host_concurrency", DEFAULTS["host_concurrency"])),
        "rate": float(getattr(args, "rate", DEFAULTS["rate"])),
        "timeout": float(getattr(args, "timeout", DEFAULTS["timeout"])),
        "output": str(getattr(args, "output", None) or DEFAULTS["output"]).strip() or "results",
        "verbose": bool(getattr(args, "verbose", False)),
        "quiet": bool(getattr(args, "quiet", False)),
        "full_ports": bool(getattr(args, "full_ports", False)),
        "resume": bool(getattr(args, "resume", False)),
        "only_admin_hosts": bool(getattr(args, "only_admin_hosts", False)),
        "exclude_cdn": bool(getattr(args, "exclude_cdn", False)),
        "exclude": exclude,
        "proxy": str(getattr(args, "proxy", None) or "").strip(),
        "time_limit": float(getattr(args, "time_limit", 0.0) or 0.0),
        "max_hosts": int(getattr(args, "max_hosts", 0) or 0),
        "ct": bool(getattr(args, "ct", True)),
        "wayback": bool(getattr(args, "wayback", True)),
        "scope_file": str(getattr(args, "scope_file", None) or "").strip(),
        "language": str(getattr(args, "language", None) or DEFAULTS["language"]).strip().lower() or "tr",
        "framework_detection": bool(getattr(args, "framework_detection", True)),
        "favicon_fingerprint": bool(getattr(args, "favicon_fingerprint", True)),
        "search_discovery": bool(getattr(args, "search_discovery", False)),
        "js_discovery": bool(getattr(args, "js_discovery", True)),
        "scan_history": bool(getattr(args, "scan_history", True)),
        "confidence_file": str(getattr(args, "confidence_file", None) or "").strip(),
        "compare_path": str(getattr(args, "compare_path", None) or "").strip(),
    }


def _coerce(key: str, value: Any) -> Any:
    default = DEFAULTS[key]
    if isinstance(default, bool):
        return bool(value)
    if isinstance(default, int) and not isinstance(default, bool):
        try:
            number = int(float(value))
        except (TypeError, ValueError):
            return default
        if key == "threads":
            return max(1, number)
        if key == "host_concurrency":
            return max(1, number)
        if key == "max_hosts":
            return max(0, number)
        return number
    if isinstance(default, float):
        try:
            number = float(value)
        except (TypeError, ValueError):
            return default
        if key == "rate":
            return max(0.2, number)
        if key == "timeout":
            return max(1.0, number)
        if key == "time_limit":
            return max(0.0, number)
        return number
    if isinstance(default, list):
        if isinstance(value, str):
            return [part.strip().lower() for part in value.split(",") if part.strip()]
        if isinstance(value, list):
            return [str(part).strip().lower() for part in value if str(part).strip()]
        return []
    return str(value or "").strip()


def load_settings(path: str | None = None) -> dict[str, Any]:
    target = path or settings_path()
    if not os.path.isfile(target):
        return dict(DEFAULTS)
    try:
        with open(target, encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return dict(DEFAULTS)
    if not isinstance(raw, dict):
        return dict(DEFAULTS)
    data = dict(DEFAULTS)
    for key in DEFAULTS:
        if key in raw:
            data[key] = _coerce(key, raw[key])
    return data


def save_settings(args: Any, path: str | None = None) -> str:
    target = path or settings_path()
    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
    payload = snapshot(args)
    tmp = target + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(tmp, target)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target


def apply_defaults(args: Any) -> None:
    for key, value in DEFAULTS.items():
        if key == "exclude":
            setattr(args, key, list(value))
        elif key == "scope_file":
            setattr(args, key, None)
        elif key == "proxy":
            setattr(args, key, None)
        elif key == "language":
            setattr(args, key, "tr")
        else:
            setattr(args, key, value)


def apply_saved_settings(args: Any, argv: list[str] | None = None, path: str | None = None) -> None:
    """Fill args from disk unless the matching CLI flag was passed."""
    locked = cli_overrides(argv or [])
    saved = load_settings(path)
    for key, value in saved.items():
        if key in locked:
            continue
        if key == "scope_file":
            setattr(args, key, value or None)
        elif key == "proxy":
            setattr(args, key, value or None)
        elif key == "exclude":
            setattr(args, key, list(value))
        elif key in {"confidence_file", "compare_path"}:
            setattr(args, key, value or None)
        else:
            setattr(args, key, value)
    lang = getattr(args, "language", None)
    if lang:
        from .i18n import set_language

        set_language(lang)


def cli_overrides(argv: list[str]) -> set[str]:
    hit: set[str] = set()
    for token in argv:
        name = token.split("=", 1)[0]
        if name in _CLI_TO_KEY:
            hit.add(_CLI_TO_KEY[name])
    return hit


def parse_input(spec: dict[str, Any], raw: str, current: Any) -> Any | None:
    text = (raw or "").strip()
    kind = spec["kind"]
    key = spec["key"]
    if kind == "lang":
        lowered = text.lower()
        if lowered in {"en", "2", "english", "ingilizce"}:
            return "en"
        if lowered in {"tr", "1", "turkce", "turkish", "türkçe"}:
            return "tr"
        if lowered in {"", "t", "toggle"}:
            return "en" if str(current).lower() == "tr" else "tr"
        return None
    if kind == "bool":
        lowered = text.lower()
        if lowered in {"1", "on", "acik", "true", "yes", "e"}:
            return True
        if lowered in {"0", "off", "kapali", "false", "no", "h"}:
            return False
        if lowered in {"", "t", "toggle"}:
            return not bool(current)
        return None
    if not text:
        return None
    if text.lower() in {"-", "yok", "sil", "none", "temizle"}:
        if kind == "list":
            return []
        if kind == "str":
            return ""
        return None
    if kind == "list":
        return _coerce(key, text)
    if kind in {"int", "float", "str"}:
        return _coerce(key, text)
    return None


def apply_to_args(args: Any, key: str, value: Any) -> None:
    if key == "scope_file":
        setattr(args, key, str(value or "").strip() or None)
    elif key == "proxy":
        setattr(args, key, str(value or "").strip() or None)
    elif key in {"confidence_file", "compare_path"}:
        setattr(args, key, str(value or "").strip() or None)
    elif key == "exclude":
        setattr(args, key, list(value or []))
    elif key == "language":
        from .i18n import set_language

        setattr(args, key, set_language(str(value or "tr")))
    else:
        setattr(args, key, value)


def setting_rows(args: Any, specs: tuple[dict[str, Any], ...] | None = None) -> list[tuple[int, str, str, str]]:
    data = snapshot(args)
    rows: list[tuple[int, str, str, str]] = []
    for idx, spec in enumerate(specs or SPECS, start=1):
        key = spec["key"]
        if key == "_speed":
            from .i18n import t

            name = detect_speed_profile(args)
            rows.append((idx, spec_label(spec), t(f"profile.{name}"), t(f"profile.hint.{name}")))
            continue
        rows.append((idx, spec_label(spec), format_value(key, data[key]), spec_hint(spec)))
    return rows


def simple_rows(args: Any) -> list[tuple[int, str, str, str]]:
    return setting_rows(args, SIMPLE_SPECS)


def settings_summary(args: Any) -> str:
    from .i18n import t

    name = detect_speed_profile(args)
    bits = [f"{t('label.speed')} {t(f'profile.{name}')}"]
    if args.only_admin_hosts:
        bits.append(t("summary.admin_only"))
    if args.resume:
        bits.append(t("label.resume"))
    if args.verbose:
        bits.append(t("summary.detail"))
    if args.exclude_cdn:
        bits.append(t("summary.skip_cdn"))
    return " | ".join(bits)


def equivalent_command(args: Any, domain: str = "HEDEF") -> str:
    from .terminal import python_cmd

    parts = [python_cmd(), "main.py", domain]
    data = snapshot(args)
    if data["threads"] != DEFAULTS["threads"]:
        parts += ["--threads", str(data["threads"])]
    if data["host_concurrency"] != DEFAULTS["host_concurrency"]:
        parts += ["--host-concurrency", str(data["host_concurrency"])]
    if data["rate"] != DEFAULTS["rate"]:
        parts += ["--rate", f"{data['rate']:g}"]
    if data["timeout"] != DEFAULTS["timeout"]:
        parts += ["--timeout", f"{data['timeout']:g}"]
    if data["output"] != DEFAULTS["output"]:
        parts += ["--output", data["output"]]
    if data["verbose"]:
        parts.append("-v")
    if data["quiet"]:
        parts.append("-q")
    if data["full_ports"]:
        parts.append("--full-ports")
    if data["resume"]:
        parts.append("--resume")
    if data["only_admin_hosts"]:
        parts.append("--only-admin-hosts")
    if data["exclude_cdn"]:
        parts.append("--exclude-cdn")
    if data["exclude"]:
        parts += ["--exclude", ",".join(data["exclude"])]
    if data["proxy"]:
        parts += ["--proxy", data["proxy"]]
    if data["time_limit"]:
        parts += ["--time-limit", f"{data['time_limit']:g}"]
    if data["max_hosts"]:
        parts += ["--max-hosts", str(data["max_hosts"])]
    if not data["ct"]:
        parts.append("--no-ct")
    if not data["wayback"]:
        parts.append("--no-wayback")
    if data["scope_file"]:
        parts += ["--scope", data["scope_file"]]
    return " ".join(parts)
