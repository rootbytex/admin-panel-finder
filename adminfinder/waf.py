from __future__ import annotations

from .util import header_get


WAF_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Cloudflare", ("cf-ray", "cf-cache-status", "cloudflare")),
    ("Akamai", ("akamai", "x-akamai-transformed")),
    ("Sucuri", ("sucuri", "x-sucuri-id")),
    ("Incapsula", ("incap_ses", "x-cdn", "incapsula")),
    ("AWS WAF", ("x-amzn-waf", "awselb", "x-amz-cf-id")),
    ("Fastly", ("fastly", "x-served-by")),
    ("Imperva", ("imperva", "x-iinfo")),
    ("ModSecurity", ("mod_security", "modsecurity")),
)


def detect_waf(headers: dict[str, str], server: str = "") -> str:
    blob = " ".join(
        [server or "", " ".join(f"{k}:{v}" for k, v in (headers or {}).items())]
    ).lower()
    if not blob.strip():
        return ""
    for name, markers in WAF_RULES:
        if any(marker in blob for marker in markers):
            return name
    server_l = (server or "").lower()
    if "cloudflare" in server_l:
        return "Cloudflare"
    if header_get(headers, "cf-ray"):
        return "Cloudflare"
    return ""
