from __future__ import annotations

from typing import Any

LANGS = ("tr", "en")
DEFAULT_LANG = "tr"

STRINGS: dict[str, dict[str, str]] = {
    "tr": {
        "menu.scan": "Tarama baslat",
        "menu.results": "Sonuclari goruntule",
        "menu.settings": "Komut ayarlari",
        "menu.upgrade": "Hatasiz guncelle (GitHub)",
        "upgrade.title": "HATASIZ GUNCELLEME",
        "upgrade.running": "GitHub'dan son hatasiz surum cekiliyor...",
        "upgrade.ok": "Kurulum bitti. Programi kapatip tekrar acin.",
        "upgrade.fail": "Guncelleme basarisiz: {err}",
        "upgrade.already": "Zaten hatasiz son surumdesiniz.",
        "upgrade.hint": "Hatasiz bir surum cikinca GitHub'dan otomatik kurulur; sen bir sey yapmazsin.",
        "menu.language": "Dil / Language",
        "menu.exit": "Cikis",
        "menu.prompt": "secim",
        "menu.invalid": "1, 2, 3, 4, 5 veya 0 yaz.",
        "menu.bye": "gule gule.",
        "menu.settings_summary": "ayar",
        "lang.title": "DIL SECIMI",
        "lang.ask": "Calisma dilini secin (sonra Ayarlar'dan degistirilebilir).",
        "lang.tr": "Turkce",
        "lang.en": "English",
        "lang.saved": "Dil kaydedildi: {lang}",
        "target.example": "ornekteki gibi: example.com",
        "target.zero": "0 = menu",
        "target.prompt": "target: ",
        "target.ok": "hedef: {domain}  |  alt alan adi taramasi acik ({n} etiket)",
        "enter.menu": "[Enter] menuye don... ",
        "enter.back": "[Enter] geri... ",
        "enter.continue": "[Enter] devam... ",
        "settings.title": "KOMUT AYARLARI",
        "settings.subtitle": "numara: ac/kapa veya hiz degistir",
        "settings.advanced": "gelismis (gerekmezse dokunma)",
        "settings.reset": "varsayilana sifirla",
        "settings.back": "menuye don",
        "settings.adv_title": "GELISMIS AYARLAR",
        "settings.adv_sub": "geri kalanlar zaten varsayilan calisir",
        "settings.pick": "secim: ",
        "settings.adv_pick": "ayar no (0=geri): ",
        "settings.invalid": "gecersiz secim.",
        "settings.new_value": "  yeni {label} [{shown}] (bos=iptal, -=sil): ",
        "settings.bad_value": "gecersiz deger.",
        "label.speed": "hiz",
        "label.verbose": "detayli log",
        "label.resume": "kalan yerden",
        "label.only_admin": "sadece admin host",
        "label.exclude_cdn": "cdn atla",
        "label.language": "dil",
        "hint.speed": "normal / hizli / dikkatli",
        "hint.verbose": "her HTTP istegini yaz",
        "hint.resume": "biten hostlari atla",
        "hint.only_admin": "apex/www + admin*",
        "hint.exclude_cdn": "cdn/static/img",
        "hint.language": "Turkce veya English",
        "results.title": "KAYITLI TARAMALAR",
        "results.empty": "henuz kayitli rapor yok. once [1] tarama baslat.",
        "cli.authorized": "authorized recon only. GET/HEAD fingerprinting. Scope is enforced.",
        "cli.target": "Target: {domain}",
        "cli.report_dir": "Rapor klasoru: {path}",
        "cli.speed": "Hiz: {threads} thread, host-concurrency {hc}, {rate} req/sn, timeout {timeout}s",
        "cli.http": "HTTP istemcisi: {client}",
        "on": "acik",
        "off": "kapali",
        "none": "(yok)",
    },
    "en": {
        "menu.scan": "Start scan",
        "menu.results": "View results",
        "menu.settings": "Scan settings",
        "menu.upgrade": "Clean upgrade (GitHub)",
        "upgrade.title": "CLEAN UPGRADE",
        "upgrade.running": "Pulling the latest clean release from GitHub...",
        "upgrade.ok": "Install finished. Close the program and open it again.",
        "upgrade.fail": "Update failed: {err}",
        "upgrade.already": "Already on the latest clean release.",
        "upgrade.hint": "When a clean update is published it is installed from GitHub automatically. You do not have to do anything.",
        "menu.language": "Language / Dil",
        "menu.exit": "Exit",
        "menu.prompt": "choice",
        "menu.invalid": "Type 1, 2, 3, 4, 5 or 0.",
        "menu.bye": "bye.",
        "menu.settings_summary": "settings",
        "lang.title": "LANGUAGE",
        "lang.ask": "Choose the UI language (you can change it later in Settings).",
        "lang.tr": "Turkish",
        "lang.en": "English",
        "lang.saved": "Language saved: {lang}",
        "target.example": "example: example.com",
        "target.zero": "0 = menu",
        "target.prompt": "target: ",
        "target.ok": "target: {domain}  |  subdomain scan on ({n} labels)",
        "enter.menu": "[Enter] back to menu... ",
        "enter.back": "[Enter] back... ",
        "enter.continue": "[Enter] continue... ",
        "settings.title": "SCAN SETTINGS",
        "settings.subtitle": "number: toggle or change speed",
        "settings.advanced": "advanced (leave defaults if unsure)",
        "settings.reset": "reset to defaults",
        "settings.back": "back to menu",
        "settings.adv_title": "ADVANCED SETTINGS",
        "settings.adv_sub": "everything else already has working defaults",
        "settings.pick": "choice: ",
        "settings.adv_pick": "setting no (0=back): ",
        "settings.invalid": "invalid choice.",
        "settings.new_value": "  new {label} [{shown}] (empty=cancel, -=clear): ",
        "settings.bad_value": "invalid value.",
        "label.speed": "speed",
        "label.verbose": "verbose log",
        "label.resume": "resume",
        "label.only_admin": "admin hosts only",
        "label.exclude_cdn": "skip CDN",
        "label.language": "language",
        "hint.speed": "normal / fast / careful",
        "hint.verbose": "print every HTTP request",
        "hint.resume": "skip finished hosts",
        "hint.only_admin": "apex/www + admin*",
        "hint.exclude_cdn": "cdn/static/img",
        "hint.language": "Turkish or English",
        "results.title": "SAVED SCANS",
        "results.empty": "no saved reports yet. start a scan with [1].",
        "cli.authorized": "authorized recon only. GET/HEAD fingerprinting. Scope is enforced.",
        "cli.target": "Target: {domain}",
        "cli.report_dir": "Report folder: {path}",
        "cli.speed": "Speed: {threads} threads, host-concurrency {hc}, {rate} req/s, timeout {timeout}s",
        "cli.http": "HTTP client: {client}",
        "on": "on",
        "off": "off",
        "none": "(none)",
    },
}

_current = DEFAULT_LANG


def normalize_lang(code: str | None) -> str:
    value = (code or "").strip().lower()
    if value in {"en", "eng", "english", "ingilizce"}:
        return "en"
    if value in {"tr", "tur", "turkish", "turkce", "türkçe"}:
        return "tr"
    return DEFAULT_LANG


def get_language() -> str:
    return _current


def set_language(code: str | None) -> str:
    global _current
    _current = normalize_lang(code)
    return _current


def t(key: str, **kwargs: Any) -> str:
    table = STRINGS.get(_current) or STRINGS[DEFAULT_LANG]
    text = table.get(key) or STRINGS[DEFAULT_LANG].get(key) or key
    if kwargs:
        try:
            return text.format(**kwargs)
        except (KeyError, ValueError):
            return text
    return text
