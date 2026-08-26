from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from bs4 import BeautifulSoup

from .constants import HTML_KEYWORDS
from .models import ProbeResult


@dataclass
class FormInfo:
    action: str = ""
    method: str = "get"
    has_password: bool = False
    has_username: bool = False
    has_email: bool = False
    has_login_button: bool = False
    inputs: list[str] = field(default_factory=list)


@dataclass
class HTMLAnalysis:
    title: str = ""
    metas: dict[str, str] = field(default_factory=dict)
    generator: str = ""
    forms: list[FormInfo] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    stylesheets: list[str] = field(default_factory=list)
    keywords_hit: list[str] = field(default_factory=list)
    has_password_form: bool = False
    has_username: bool = False
    has_login_button: bool = False
    dashboard_keyword: bool = False
    admin_keyword: bool = False
    management_keyword: bool = False
    icon_href: str = ""
    text_sample: str = ""


class HTMLAnalyzer:
    USERNAME_NAMES = ("user", "username", "login", "email", "userid", "log", "name")
    PASSWORD_TYPES = ("password",)
    LOGIN_BUTTON_RE = re.compile(r"(log\s*in|sign\s*in|giriş|oturum|submit|continue)", re.I)

    def analyze(self, html: str, probe: ProbeResult | None = None) -> HTMLAnalysis:
        result = HTMLAnalysis()
        if probe is not None and probe.title:
            result.title = probe.title
        if not html:
            return result
        soup = BeautifulSoup(html, "html.parser")
        title_tag = soup.find("title")
        if title_tag and title_tag.get_text():
            result.title = re.sub(r"\s+", " ", title_tag.get_text()).strip()[:200]
        for meta in soup.find_all("meta"):
            name = (meta.get("name") or meta.get("property") or "").strip().lower()
            content = (meta.get("content") or "").strip()
            if name and content:
                result.metas[name] = content
                if name == "generator":
                    result.generator = content
        for form in soup.find_all("form"):
            info = self._form_info(form)
            result.forms.append(info)
            if info.has_password:
                result.has_password_form = True
            if info.has_username:
                result.has_username = True
            if info.has_login_button:
                result.has_login_button = True
        for tag, attr, bucket in (
            ("a", "href", result.links),
            ("script", "src", result.scripts),
            ("link", "href", result.stylesheets),
            ("img", "src", result.links),
        ):
            for node in soup.find_all(tag):
                value = (node.get(attr) or "").strip()
                if value:
                    bucket.append(value)
                if tag == "link":
                    rel_raw = node.get("rel") or []
                    if isinstance(rel_raw, str):
                        rel_raw = [rel_raw]
                    rel = " ".join(str(x) for x in rel_raw).lower()
                    if "stylesheet" in rel and value and value not in result.stylesheets:
                        result.stylesheets.append(value)
                    if not result.icon_href and value and any(k in rel for k in ("icon", "shortcut")):
                        result.icon_href = value
        for script in soup.find_all("script"):
            if script.get("src"):
                continue
            text = script.string or script.get_text() or ""
            if text.strip():
                result.inline_scripts.append(text[:8000])
        text = soup.get_text(" ", strip=True)[:4000].lower()
        result.text_sample = text
        title_l = (result.title or "").lower()
        blob = f"{title_l} {text} {result.generator.lower()}"
        for keyword in HTML_KEYWORDS:
            if keyword.lower() in blob:
                result.keywords_hit.append(keyword)
        result.dashboard_keyword = any(k in blob for k in ("dashboard", "kontrol paneli"))
        result.admin_keyword = any(k in blob for k in ("admin", "administrator", "yönetim"))
        result.management_keyword = any(k in blob for k in ("management", "manage", "yönetim"))
        return result

    def _form_info(self, form: Any) -> FormInfo:
        info = FormInfo(
            action=(form.get("action") or "").strip(),
            method=(form.get("method") or "get").strip().lower(),
        )
        for inp in form.find_all(["input", "button"]):
            itype = (inp.get("type") or "").lower()
            name = (inp.get("name") or inp.get("id") or "").lower()
            value = (inp.get("value") or inp.get_text() or "").lower()
            info.inputs.append(name or itype)
            if itype in self.PASSWORD_TYPES or name == "password" or name == "passwd":
                info.has_password = True
            if itype in ("email",) or name in ("email", "e-mail"):
                info.has_email = True
                info.has_username = True
            if name in self.USERNAME_NAMES or itype == "email":
                info.has_username = True
            if itype in ("submit", "button") and self.LOGIN_BUTTON_RE.search(f"{name} {value}"):
                info.has_login_button = True
        return info
