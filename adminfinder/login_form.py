from __future__ import annotations

import re
from dataclasses import dataclass, field

from .html_analyzer import FormInfo, HTMLAnalysis

LOGIN_WORDS = re.compile(
    r"(log[\s_-]*in|sign[\s_-]*in|sign[\s_-]*on|authenticate|oturum|giris|giriş|auth)",
    re.I,
)
ADMIN_WORDS = re.compile(r"(admin|administrator|backend|dashboard|panel|yonetim|yönetim)", re.I)
PANEL_HTML_HINTS = (
    "wp-login",
    "wp-admin",
    "pma_username",
    "csrfmiddlewaretoken",
    "option=com_login",
    "session_login.cgi",
    "cpanel",
    "plesk",
    "webmin",
    "joomla",
    "django administration",
)


@dataclass
class LoginFormVerdict:
    is_login: bool = False
    score: int = 0
    signals: list[str] = field(default_factory=list)
    action: str = ""


def detect_login_form(html: HTMLAnalysis | None, body: str = "", title: str = "") -> LoginFormVerdict:
    """Require multiple signals so a lone search box is not a login panel."""
    verdict = LoginFormVerdict()
    if html is None and not body:
        return verdict
    blob = " ".join(
        [
            title or (html.title if html else ""),
            body[:8000] if body else "",
            html.text_sample if html else "",
            html.generator if html else "",
        ]
    ).lower()
    forms = list(html.forms) if html else []
    best = _best_form(forms)
    if best:
        verdict.action = best.action
        if best.has_password:
            _add(verdict, "password_field", 30)
        if best.has_username or best.has_email:
            _add(verdict, "username_field", 15)
        if best.has_login_button:
            _add(verdict, "login_button", 15)
        if LOGIN_WORDS.search(best.action or "") or ADMIN_WORDS.search(best.action or ""):
            _add(verdict, "login_action", 10)
    elif html and html.has_password_form:
        _add(verdict, "password_field", 30)
        if html.has_username:
            _add(verdict, "username_field", 15)
        if html.has_login_button:
            _add(verdict, "login_button", 15)
    if LOGIN_WORDS.search(blob):
        _add(verdict, "login_keyword", 8)
    if ADMIN_WORDS.search(blob):
        _add(verdict, "admin_keyword", 6)
    if any(hint in blob for hint in PANEL_HTML_HINTS):
        _add(verdict, "panel_html_signature", 12)
    # Two independent signals minimum (password + something else, or three weaker hits).
    unique = set(verdict.signals)
    strong = unique & {"password_field", "panel_html_signature"}
    verdict.is_login = bool(strong and len(unique) >= 2) or len(unique) >= 3
    if verdict.is_login:
        _add(verdict, "login_form", 0)
    return verdict


def _best_form(forms: list[FormInfo]) -> FormInfo | None:
    if not forms:
        return None
    return max(
        forms,
        key=lambda item: (
            int(item.has_password),
            int(item.has_username or item.has_email),
            int(item.has_login_button),
        ),
    )


def _add(verdict: LoginFormVerdict, key: str, weight: int) -> None:
    if key not in verdict.signals:
        verdict.signals.append(key)
        verdict.score += weight
