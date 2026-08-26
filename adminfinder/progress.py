from __future__ import annotations

import sys
import threading
from datetime import datetime
from typing import TextIO
from urllib.parse import urlparse

from colorama import Fore, Style, init as colorama_init

from .baseline import looks_like_404_title
from .models import PanelFinding, ProbeResult
from .redirect import canonical_host_redirect
from .util import hostname_from_url

_INIT_LOCK = threading.Lock()
_COLORAMA_READY = False

_LOGIN_HINTS = (
    "/login",
    "/signin",
    "/admin",
    "/auth",
    "/wp-login",
    "/giris",
    "/yonetim",
    "/owa",
    "/cpanel",
    "/webmail",
)


def _ensure_colorama() -> None:
    global _COLORAMA_READY
    if _COLORAMA_READY:
        return
    with _INIT_LOCK:
        if _COLORAMA_READY:
            return
        colorama_init(autoreset=True)
        _COLORAMA_READY = True


def _status_color(status: int | None, error: str | None) -> str:
    if error and status is None:
        return Fore.RED
    if status is None:
        return Fore.RED
    if status in (200, 201, 204):
        return Fore.GREEN
    if status in (301, 302, 303, 307, 308):
        return Fore.YELLOW
    if status in (401, 403):
        return Fore.CYAN
    if status in (404, 410):
        return Fore.WHITE
    if 400 <= status < 600:
        return Fore.RED
    return Fore.WHITE


def _status_bucket(probe: ProbeResult) -> str:
    if probe.status in (200, 201, 204) and looks_like_404_title(probe.title):
        return "soft"
    if probe.status in (200, 201, 204):
        return "200"
    if probe.status in (401,):
        return "401"
    if probe.status in (403,):
        return "403"
    if probe.status in (404, 410):
        return "404"
    if probe.status in (301, 302, 303, 307, 308):
        return "30x"
    if probe.error and str(probe.error).startswith("timeout"):
        return "timeout"
    return "other"


class LiveDisplay:
    """Compact live console: interesting hits + one progress line. Full log on disk."""

    def __init__(
        self,
        enabled: bool = True,
        stream: TextIO | None = None,
        log_path: str | None = None,
        status_log=None,
        verbose_dns: bool = False,
        verbose_http: bool = False,
    ) -> None:
        self.enabled = enabled
        self.stream = stream if stream is not None else sys.stderr
        self.log_path = log_path
        self.status_log = status_log
        self.verbose_dns = verbose_dns
        self.verbose_http = verbose_http
        self._lock = threading.RLock()
        self._done = 0
        self._total = 0
        self._counts = {"200": 0, "401": 0, "403": 0, "404": 0, "30x": 0, "timeout": 0, "soft": 0, "other": 0}
        self._progress_open = False
        self.hud = None
        if enabled:
            _ensure_colorama()

    def attach_hud(self, hud) -> None:
        self.hud = hud

    def _hud_live(self) -> bool:
        return self.hud is not None and getattr(self.hud, "_live", None) is not None

    def begin_http(self, total: int) -> None:
        with self._lock:
            self._total += max(0, int(total or 0))
        if self.hud is not None:
            self.hud.sync(self._done, self._total, self._counts)

    def phase(self, message: str) -> None:
        if self.hud is not None:
            self.hud.set_phase(message)
        if self._hud_live():
            self._append_log(f"[*] {message}")
            return
        self._write(f"{Fore.BLUE}[*]{Style.RESET_ALL} {message}", f"[*] {message}")

    def note(self, message: str) -> None:
        """Log a one-off fact without freezing the live status row."""
        if self.hud is not None:
            self.hud.sync(self._done, self._total, self._counts, message)
        if self._hud_live():
            self._append_log(f"[*] {message}")
            return
        self._write(f"{Fore.BLUE}[*]{Style.RESET_ALL} {message}", f"[*] {message}")

    def tick(self, message: str) -> None:
        """Single overwriting status line so long phases (DNS) look alive."""
        if self.hud is not None:
            self.hud.set_status(message)
            return
        if not self.enabled:
            return
        stamp = datetime.now().strftime("%H:%M:%S")
        line = f"\r{stamp} {Fore.BLUE}[~]{Style.RESET_ALL} {message}"
        pad = " " * 8
        with self._lock:
            self.stream.write(line + pad)
            self.stream.flush()
            self._progress_open = True

    def dns(self, hostname: str, ips: list[str], wildcard: bool = False) -> None:
        extra = " (wildcard)" if wildcard else ""
        ip_txt = ", ".join(ips) if ips else "IP yok"
        line = f"[DNS] {hostname} -> {ip_txt}{extra}"
        label = hostname.split(".")[0].lower()
        high = wildcard or label in {
            "admin",
            "portal",
            "panel",
            "cpanel",
            "webmail",
            "login",
            "www",
            "mail",
            "dashboard",
        }
        if (not self.verbose_dns) and (not high):
            self._append_log(line)
            return
        if self._hud_live() and not self.verbose_dns:
            self.hud.sync(self._done, self._total, self._counts, f"DNS {hostname} -> {ip_txt}{extra}")
            self._append_log(line)
            return
        self._write(f"{Fore.MAGENTA}[DNS]{Style.RESET_ALL} {hostname} -> {ip_txt}{extra}", line)

    def http(self, probe: ProbeResult, method: str = "GET") -> None:
        if probe.error in {"cancelled", "duplicate"}:
            return
        if probe.status is not None:
            if probe.status in (200, 201, 204) and looks_like_404_title(probe.title):
                code = "200/SOFT404"
            else:
                code = str(probe.status)
        elif probe.error:
            if str(probe.error).startswith("timeout"):
                code = "TIMEOUT"
            else:
                code = "HATA"
        else:
            code = "-"
        parts = [f"[{method}]", probe.url, "->", code]
        if probe.location:
            parts.extend(["Location:", probe.location])
        if probe.title:
            title = probe.title.replace("\n", " ").strip()[:80]
            parts.extend(["|", title])
        if probe.response_time:
            parts.append(f"({probe.response_time:.2f}s)")
        plain = " ".join(parts)
        color = _status_color(probe.status, probe.error)
        shown = (
            f"{Fore.WHITE}[{method}]{Style.RESET_ALL} {probe.url} -> "
            f"{color}{code}{Style.RESET_ALL}"
        )
        if probe.location:
            shown += f" Location: {probe.location}"
        if probe.title:
            shown += f" | {probe.title.replace(chr(10), ' ').strip()[:80]}"
        if probe.response_time:
            shown += f" ({probe.response_time:.2f}s)"
        with self._lock:
            self._done += 1
            bucket = _status_bucket(probe)
            self._counts[bucket] = self._counts.get(bucket, 0) + 1
        if self.status_log is not None:
            try:
                self.status_log.record(probe, method)
            except Exception:
                pass
        self._append_log(plain)
        event = None
        if self._show_http_line(probe):
            event = f"[{method}] {probe.url} -> {code}"
            if probe.title:
                event += f" | {probe.title.replace(chr(10), ' ').strip()[:60]}"
        if self.hud is not None:
            host = hostname_from_url(probe.url) or ""
            path = urlparse(probe.url).path or "/"
            self.hud.set_status(f"{method} {host}{path} -> {code}")
            self.hud.sync(self._done, self._total, self._counts, event)
            if self._hud_live() and not self.verbose_http:
                return
        if self._show_http_line(probe):
            self._write(shown, plain, to_log=False)
        else:
            self._render_progress()

    def finding(self, finding: PanelFinding) -> None:
        if finding.level in {"IGNORE"}:
            return
        if finding.level == "LOW" and finding.status not in (401, 403):
            return
        line = (
            f"[+] BULUNDU: {finding.url} [{finding.type}] "
            f"- Durum: {finding.status} - Confidence: {finding.confidence}"
        )
        if self.hud is not None:
            self.hud.add_finding(
                f"[bold green][+][/] {finding.url}  [{finding.type}]  "
                f"{finding.status}  conf {finding.confidence}"
            )
            if self._hud_live() and not self.verbose_http:
                self._append_log(line)
                return
        self._write(f"{Fore.GREEN}{line}{Style.RESET_ALL}", line)

    def finish(self) -> None:
        self._end_progress()

    def _show_http_line(self, probe: ProbeResult) -> bool:
        if self.verbose_http:
            return True
        if probe.status in (200, 201, 204):
            return not looks_like_404_title(probe.title)
        if probe.status in (401, 403):
            return True
        if probe.status in (301, 302, 303, 307, 308) and probe.location:
            if canonical_host_redirect(probe.url, probe.location):
                return False
            loc = (probe.location or "").lower()
            return any(token in loc for token in _LOGIN_HINTS)
        return False

    def _progress_text(self) -> str:
        total = self._total or self._done
        c = self._counts
        return (
            f"{self._done}/{total}  "
            f"{Fore.GREEN}200:{c['200']}{Style.RESET_ALL}  "
            f"{Fore.CYAN}401:{c['401']}{Style.RESET_ALL}  "
            f"{Fore.CYAN}403:{c['403']}{Style.RESET_ALL}  "
            f"404:{c['404']}  "
            f"{Fore.YELLOW}soft:{c['soft']}{Style.RESET_ALL}  "
            f"{Fore.YELLOW}30x:{c['30x']}{Style.RESET_ALL}  "
            f"{Fore.RED}timeout:{c['timeout']}{Style.RESET_ALL}"
        )

    def _plain_progress(self) -> str:
        total = self._total or self._done
        c = self._counts
        return (
            f"{self._done}/{total}  200:{c['200']}  401:{c['401']}  "
            f"403:{c['403']}  404:{c['404']}  soft:{c['soft']}  30x:{c['30x']}  timeout:{c['timeout']}"
        )

    def _render_progress(self) -> None:
        if not self.enabled:
            return
        stamp = datetime.now().strftime("%H:%M:%S")
        line = f"\r{stamp} {self._progress_text()}   "
        with self._lock:
            self.stream.write(line)
            self.stream.flush()
            self._progress_open = True

    def _end_progress(self) -> None:
        if not self.enabled:
            return
        with self._lock:
            if self._progress_open:
                self.stream.write("\n")
                self.stream.flush()
                self._progress_open = False

    def _write(self, colored: str, plain: str, to_log: bool = True) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        if self.enabled:
            self._end_progress()
            with self._lock:
                self.stream.write(f"{stamp} {colored}\n")
                self.stream.flush()
        if to_log:
            self._append_log(f"{stamp} {plain}")

    def _append_log(self, line: str) -> None:
        if not self.log_path:
            return
        try:
            with self._lock:
                with open(self.log_path, "a", encoding="utf-8") as handle:
                    handle.write(line.rstrip() + "\n")
        except OSError:
            pass
