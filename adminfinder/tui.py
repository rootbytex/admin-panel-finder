from __future__ import annotations

import json
import os
import sys
import threading
import time
from collections import deque
from typing import Any, TextIO

from colorama import Fore, Style

from . import __version__
from .brand import BADGES, GITHUB, LOGO_LINES, LOGO_MARK, OWNER, TAGLINE, TOOL
from .terminal import ansi_ok, clear_screen, configure_terminal, unicode_ok

_SPINNER = "|/-\\"


def _out(stream: TextIO | None) -> TextIO:
    return stream if stream is not None else sys.stdout


def _console(stream: TextIO | None = None, force: bool = False):
    from rich.console import Console

    return Console(
        file=stream if stream is not None else sys.stdout,
        highlight=False,
        soft_wrap=True,
        force_terminal=bool(force or (stream is None and sys.stdout.isatty())),
        color_system="standard",
        legacy_windows=sys.platform == "win32" and not ansi_ok(),
        no_color=False,
    )


def print_banner(*, stream: TextIO | None = None, compact: bool = False) -> None:
    """ASCII logo — Windows cmd, Linux, macOS, Termux."""
    configure_terminal()
    out = _out(stream)
    color = stream is None
    cya = Fore.CYAN if color else ""
    mag = Fore.MAGENTA if color else ""
    rst = Style.RESET_ALL if color else ""
    dim = Style.DIM if color else ""
    br = Style.BRIGHT if color else ""
    out.write("\n")
    if compact:
        out.write(f"  {cya}{br}{TOOL}{rst}  {dim}v{__version__}{rst}    owner {mag}{br}{OWNER}{rst}\n")
        out.flush()
        return
    for line in LOGO_LINES:
        out.write(f"  {cya}{br}{line}{rst}\n")
    out.write(f"          {mag}{br}{LOGO_MARK}{rst}    {dim}v{__version__}{rst}\n")
    out.write("\n")
    out.write(f"  {br}{TOOL}{rst}    owner {mag}{br}{OWNER}{rst}\n")
    out.write(f"  {dim}{TAGLINE}{rst}\n")
    chips = "  ".join(f"[{item}]" for item in BADGES)
    out.write(f"  {dim}{chips}{rst}\n")
    out.flush()


def play_intro(*, stream: TextIO | None = None, animated: bool = True) -> None:
    """Opening banner. Colorama + ASCII so Windows cmd / Linux / macOS all render it."""
    configure_terminal()
    if stream is None:
        clear_screen()
    print_banner(stream=stream, compact=False)
    out = _out(stream)
    rst = Style.RESET_ALL if stream is None else ""
    mag = Fore.MAGENTA if stream is None else ""
    br = Style.BRIGHT if stream is None else ""

    if not animated:
        out.write(f"  * system ready    session owner {OWNER}\n\n")
        out.flush()
        return

    width = 28
    steps = 20 if stream is None else 3
    for i in range(steps + 1):
        pct = int(i * 100 / steps)
        filled = int(width * i / steps)
        meter = "#" * filled + "-" * (width - filled)
        out.write(f"\r  boot [{meter}] {pct:3d}%")
        out.flush()
        if stream is None:
            time.sleep(0.035)
    out.write("\n")
    out.write(f"  {Fore.GREEN if stream is None else ''}*{rst} system ready    session owner {mag}{br}{OWNER}{rst}\n\n")
    out.flush()


def ask_target(existing: str = "", *, resolve: bool = True) -> str:
    from .i18n import t
    from .target import validate_target
    from .wordlists import load_subdomain_wordlist

    if existing.strip():
        domain, err = validate_target(existing, resolve=resolve)
        if not err:
            return domain
        print(f"  {err}")
        return ""
    print(f"  {t('target.example')}")
    print(f"  {t('target.zero')}")
    while True:
        try:
            sys.stdout.write("  target: ")
            sys.stdout.flush()
            raw = input().strip()
        except EOFError:
            return ""
        except UnicodeDecodeError:
            print(f"  {t('target.bad_shape')}")
            continue
        if not raw or raw in {"0", "q", "Q"}:
            return ""
        domain, err = validate_target(raw, resolve=resolve)
        if not err:
            n_sub = len(load_subdomain_wordlist())
            print(f"  {t('target.ok', domain=domain, n=n_sub)}")
            return domain
        print(f"  {err}")


def ask_line(prompt: str) -> str:
    try:
        sys.stdout.write(prompt)
        sys.stdout.flush()
        return input().strip()
    except EOFError:
        return ""
    except UnicodeDecodeError:
        return ""


def show_menu(*, stream: TextIO | None = None, summary: str = "") -> None:
    from .i18n import t

    if stream is None:
        clear_screen()
    print_banner(stream=stream, compact=False)
    out = _out(stream)
    cya = Fore.CYAN if stream is None else ""
    mag = Fore.MAGENTA if stream is None else ""
    rst = Style.RESET_ALL if stream is None else ""
    br = Style.BRIGHT if stream is None else ""
    dim = Style.DIM if stream is None else ""
    out.write("\n")
    out.write(f"    {cya}{br}[1]{rst}  {t('menu.scan')}\n")
    out.write(f"    {cya}{br}[2]{rst}  {t('menu.results')}\n")
    out.write(f"    {cya}{br}[3]{rst}  {t('menu.settings')}\n")
    out.write(f"    {cya}{br}[4]{rst}  {t('menu.upgrade')}\n")
    out.write(f"    {cya}{br}[5]{rst}  {t('menu.language')}\n")
    out.write(f"    {dim}[0]{rst}  {t('menu.exit')}\n")
    out.write("\n")
    if summary:
        out.write(f"  {dim}{t('menu.settings_summary')}{rst}  {summary}\n")
    out.write(f"  {mag}{br}{t('menu.prompt')}{rst}  (1/2/3/4/5/0): ")
    out.flush()


def print_settings_screen(
    rows: list[tuple[int, str, str, str]],
    *,
    title: str | None = None,
    subtitle: str | None = None,
    extras: list[tuple[str, str]] | None = None,
    stream: TextIO | None = None,
) -> None:
    from .i18n import t

    print_banner(stream=stream, compact=True)
    out = _out(stream)
    cya = Fore.CYAN if stream is None else ""
    rst = Style.RESET_ALL if stream is None else ""
    br = Style.BRIGHT if stream is None else ""
    dim = Style.DIM if stream is None else ""
    out.write("\n")
    out.write(f"  {cya}{br}{title or t('settings.title')}{rst}    {dim}{subtitle or t('settings.subtitle')}{rst}\n")
    out.write("\n")
    for idx, label, value, hint in rows:
        out.write(f"    {cya}{br}[{idx}]{rst}  {label:<20} {br}{value:<12}{rst} {dim}{hint}{rst}\n")
    for key, label in extras or []:
        out.write(f"    {dim}[{key}]{rst}  {label}\n")
    out.write("\n")
    out.flush()


def list_result_dirs(base: str = "results") -> list[tuple[str, str]]:
    """Newest-first (name, path) under results/."""
    root = base or "results"
    if not os.path.isdir(root):
        return []
    found: list[tuple[float, str, str]] = []
    try:
        names = os.listdir(root)
    except OSError:
        return []
    for name in names:
        path = os.path.join(root, name)
        if not os.path.isdir(path):
            continue
        has_report = False
        try:
            for fname in os.listdir(path):
                lower = fname.lower()
                if lower.endswith((".txt", ".json", ".csv", ".html", ".log")):
                    has_report = True
                    break
        except OSError:
            continue
        if not has_report:
            continue
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            mtime = 0.0
        found.append((mtime, name, os.path.abspath(path)))
    found.sort(key=lambda item: item[0], reverse=True)
    return [(name, path) for _mtime, name, path in found]


def print_saved_report(path: str, *, stream: TextIO | None = None) -> None:
    out = _out(stream)
    cya = Fore.CYAN if stream is None else ""
    rst = Style.RESET_ALL if stream is None else ""
    br = Style.BRIGHT if stream is None else ""
    name = os.path.basename(path.rstrip("\\/"))
    out.write(f"\n  {cya}{br}=== {name} ==={rst}\n")
    summary_path = os.path.join(path, "summary.json")
    if os.path.isfile(summary_path):
        try:
            with open(summary_path, encoding="utf-8") as handle:
                data = json.loads(handle.read())
            out.write(
                f"  hosts {data.get('hosts_discovered', '-')}  |  "
                f"findings {data.get('findings', '-')}  |  "
                f"confirmed {data.get('confirmed', 0)}  high {data.get('high', 0)}  "
                f"medium {data.get('medium', 0)}\n"
            )
            if data.get("started"):
                out.write(f"  started {data.get('started')}  finished {data.get('finished') or '-'}\n")
        except (OSError, json.JSONDecodeError):
            pass
    panels = os.path.join(path, "admin_panels.txt")
    if os.path.isfile(panels):
        try:
            with open(panels, encoding="utf-8", errors="replace") as handle:
                body = handle.read().strip()
        except OSError:
            body = ""
        if body:
            out.write("\n")
            for line in body.splitlines()[:80]:
                out.write(f"  {line}\n")
            extra = max(0, len(body.splitlines()) - 80)
            if extra:
                out.write(f"  ... +{extra} satir  ({panels})\n")
        else:
            out.write("  panel bulunamadi (dosya bos).\n")
    else:
        out.write("  admin_panels.txt yok.\n")
    html = os.path.join(path, "report.html")
    all_txt = os.path.join(path, "all.txt")
    if os.path.isfile(html):
        out.write(f"  HTML  {html}\n")
    if os.path.isfile(all_txt):
        out.write(f"  log   {all_txt}\n")
    out.write("\n")
    out.flush()


_FILE_PRIORITY = (
    "admin_panels.txt",
    "all.txt",
    "200.txt",
    "301.txt",
    "302.txt",
    "401.txt",
    "403.txt",
    "404.txt",
    "SOFT404.txt",
    "TIMEOUT.txt",
    "HATA.txt",
    "discovered_hosts.txt",
    "open_services.txt",
    "out_of_scope.txt",
    "http_requests.txt",
    "errors.log",
    "summary.json",
    "admin_panels.json",
    "admin_panels.csv",
    "report.html",
    "state.json",
)


def format_size(n: int) -> str:
    size = max(0, int(n))
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def list_report_files(folder: str) -> list[tuple[str, str, int]]:
    """Text-first listing of report files in a target result folder."""
    if not os.path.isdir(folder):
        return []
    rank = {name.lower(): idx for idx, name in enumerate(_FILE_PRIORITY)}
    found: list[tuple[str, str, int]] = []
    try:
        names = os.listdir(folder)
    except OSError:
        return []
    for name in names:
        path = os.path.join(folder, name)
        if not os.path.isfile(path):
            continue
        lower = name.lower()
        if not lower.endswith((".txt", ".json", ".csv", ".html", ".log")):
            continue
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        found.append((name, os.path.abspath(path), size))

    def key(item: tuple[str, str, int]) -> tuple[int, int, str]:
        lower = item[0].lower()
        if lower in rank:
            return (0, rank[lower], lower)
        if lower.endswith(".txt"):
            return (1, 0, lower)
        return (2, 0, lower)

    found.sort(key=key)
    return found


def print_folder_list(items: list[tuple[str, str]], *, stream: TextIO | None = None) -> None:
    from .i18n import t

    print_banner(stream=stream, compact=True)
    out = _out(stream)
    cya = Fore.CYAN if stream is None else ""
    rst = Style.RESET_ALL if stream is None else ""
    br = Style.BRIGHT if stream is None else ""
    dim = Style.DIM if stream is None else ""
    out.write("\n")
    out.write(f"  {cya}{br}{t('results.title')}{rst}\n")
    out.write("\n")
    if not items:
        out.write(f"  {t('results.empty')}\n")
        out.flush()
        return
    for idx, (name, path) in enumerate(items, start=1):
        files = list_report_files(path)
        txt_n = sum(1 for fname, _p, _s in files if fname.lower().endswith(".txt"))
        out.write(f"    {cya}{br}[{idx}]{rst}  {name:<28}  {t('results.file_count', txt=txt_n, n=len(files))}\n")
        out.write(f"         {dim}{path}{rst}\n")
    out.write("\n")
    out.flush()


def print_file_list(folder: str, files: list[tuple[str, str, int]], *, stream: TextIO | None = None) -> None:
    from .i18n import t

    print_banner(stream=stream, compact=True)
    out = _out(stream)
    cya = Fore.CYAN if stream is None else ""
    rst = Style.RESET_ALL if stream is None else ""
    br = Style.BRIGHT if stream is None else ""
    dim = Style.DIM if stream is None else ""
    name = os.path.basename(folder.rstrip("\\/"))
    out.write("\n")
    out.write(f"  {cya}{br}{t('results.files')}{rst}    {name}\n")
    out.write(f"  {dim}{folder}{rst}\n")
    out.write("\n")
    if not files:
        out.write(f"  {t('results.empty_folder')}\n")
        out.flush()
        return
    for idx, (fname, _path, size) in enumerate(files, start=1):
        kind = fname.split(".")[-1].lower() if "." in fname else "?"
        out.write(f"    {cya}{br}[{idx}]{rst}  {fname:<28}  {format_size(size):>8}  {kind}\n")
    out.write("\n")
    out.flush()


def print_text_file(
    path: str,
    *,
    stream: TextIO | None = None,
    start: int = 0,
    max_lines: int = 70,
) -> tuple[int, int]:
    """Print a slice of a report file. Returns (next_start, total_lines)."""
    from .i18n import t

    out = _out(stream)
    cya = Fore.CYAN if stream is None else ""
    rst = Style.RESET_ALL if stream is None else ""
    br = Style.BRIGHT if stream is None else ""
    dim = Style.DIM if stream is None else ""
    name = os.path.basename(path)
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError as extra:
        out.write(f"  {t('results.file_fail', err=extra)}\n")
        out.flush()
        return (0, 0)
    total = len(lines)
    begin = max(0, int(start))
    count = max(1, int(max_lines))
    shown = lines[begin : begin + count]
    end = begin + len(shown)
    out.write(f"\n  {cya}{br}=== {name} ==={rst}\n")
    out.write(f"  {dim}{path}{rst}\n")
    if total == 0:
        out.write(f"  {t('results.empty_file')}\n")
        out.flush()
        return (0, 0)
    out.write(f"  {dim}{t('results.lines', a=begin + 1, b=end, total=total)}{rst}\n")
    out.write(f"  {cya}{br}--------------------------------------------------------------{rst}\n")
    for line in shown:
        out.write(f"  {line}\n")
    out.write(f"  {cya}{br}--------------------------------------------------------------{rst}\n")
    if end < total:
        out.write(f"  {t('results.more_lines', n=total - end)}\n")
    out.flush()
    return (end, total)


def bar(done: int, total: int, width: int = 28) -> str:
    total = max(1, int(total or 1))
    done = max(0, int(done))
    filled = min(width, int(width * min(done, total) / total))
    if unicode_ok():
        return "█" * filled + "░" * (width - filled)
    return "#" * filled + "-" * (width - filled)


class ScanHUD:
    """Live dashboard during a scan. Uses Rich only when the console understands ANSI."""

    def __init__(
        self,
        *,
        target: str,
        output_dir: str,
        http_client: str,
        console: Any | None = None,
    ) -> None:
        configure_terminal()
        self.target = target
        self.output_dir = output_dir
        self.http_client = http_client
        self.phase = "starting"
        self.status = ""
        self.done = 0
        self.total = 0
        self.counts = {"200": 0, "401": 0, "403": 0, "404": 0, "30x": 0, "timeout": 0, "soft": 0, "other": 0}
        self.events: deque[str] = deque(maxlen=7)
        self.findings: deque[str] = deque(maxlen=5)
        self.started = time.monotonic()
        self._lock = threading.RLock()
        self._live = None
        self._console = console
        self._spin = 0

    def start(self) -> None:
        if not ansi_ok():
            return
        try:
            from rich.live import Live
        except Exception:
            return
        try:
            console = self._console or _console()
            self._live = Live(
                self,
                console=console,
                refresh_per_second=12,
                transient=False,
            )
            self._live.start()
        except Exception:
            self._live = None

    def stop(self) -> None:
        live = self._live
        self._live = None
        if live is not None:
            try:
                live.update(self.render(), refresh=True)
                live.stop()
            except Exception:
                pass

    def set_phase(self, message: str) -> None:
        with self._lock:
            self.phase = message
            self.events.append(message)
        self._refresh()

    def set_status(self, message: str) -> None:
        with self._lock:
            self.status = message
            self._spin += 1
        self._refresh()

    def sync(self, done: int, total: int, counts: dict[str, int], event: str | None = None) -> None:
        with self._lock:
            self.done = int(done)
            self.total = int(total)
            self.counts = dict(counts)
            if event:
                self.events.append(event)
        self._refresh()

    def add_finding(self, line: str) -> None:
        with self._lock:
            self.findings.append(line)
            self.events.append(line)
        self._refresh()

    def __rich__(self):
        with self._lock:
            self._spin += 1
        return self.render()

    def _refresh(self) -> None:
        """State is read by Live via __rich__ on every tick (clock + counters stay live)."""
        return

    def render(self):
        from rich import box
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text

        with self._lock:
            elapsed = int(time.monotonic() - self.started)
            mm, ss = divmod(elapsed, 60)
            spin = _SPINNER[self._spin % len(_SPINNER)]
            total = self.total or self.done or 1
            pct = min(100, int(100 * self.done / total)) if total else 0
            c = dict(self.counts)
            events = list(self.events)
            findings = list(self.findings)
            status = self.status
            phase = self.phase
            done, tot = self.done, self.total

        header = Table.grid(expand=True)
        header.add_column(justify="left")
        header.add_column(justify="right")
        header.add_row(
            Text.from_markup(
                f"[bold cyan]{TOOL}[/] [dim]v{__version__}[/]   "
                f"[dim]owner[/] [bold magenta]{OWNER}[/]"
            ),
            Text.from_markup(f"[dim]{mm:02d}:{ss:02d}[/]  [bold]{spin}[/]"),
        )
        header.add_row(
            Text.from_markup(f"[bold]target[/]  [cyan]{self.target}[/]"),
            Text.from_markup("[dim]GET/HEAD  in-scope only[/]"),
        )

        stats = Table.grid(padding=(0, 2))
        stats.add_row(
            Text.from_markup(f"[green]200[/] {c.get('200', 0)}"),
            Text.from_markup(f"[cyan]401[/] {c.get('401', 0)}"),
            Text.from_markup(f"[cyan]403[/] {c.get('403', 0)}"),
            Text.from_markup(f"[white]404[/] {c.get('404', 0)}"),
            Text.from_markup(f"[yellow]soft[/] {c.get('soft', 0)}"),
            Text.from_markup(f"[yellow]30x[/] {c.get('30x', 0)}"),
            Text.from_markup(f"[red]timeout[/] {c.get('timeout', 0)}"),
        )

        meter = Table.grid(expand=True)
        meter.add_column()
        meter.add_row(
            Text.from_markup(
                f"[bold magenta]HTTP[/]  [cyan]{bar(done, tot)}[/]  "
                f"[bold]{done}[/]/[dim]{tot or '?'}[/]  [dim]{pct}%[/]"
            )
        )
        meter.add_row(Text.from_markup(f"[dim]{spin}[/]  {status or phase}"))
        meter.add_row(stats)

        log_lines = events[-7:] or ["waiting for probes..."]
        log = Text("\n".join(log_lines), style="white")
        hits = "\n".join(findings) if findings else "[dim]no confirmed panels yet[/]"
        body = Table.grid(expand=True, padding=(0, 0, 1, 0))
        body.add_row(header)
        body.add_row(meter)
        box_style = box.ASCII if not unicode_ok() else box.SQUARE
        body.add_row(Panel(log, title="live", border_style="blue", padding=(0, 1), box=box_style))
        body.add_row(
            Panel(Text.from_markup(str(hits)), title="findings", border_style="blue", padding=(0, 1), box=box_style)
        )

        return Panel(
            body,
            title=f"[bold cyan]{TOOL}[/]",
            subtitle=f"[dim]{self.http_client}  |  {self.output_dir}[/]",
            border_style="cyan",
            padding=(1, 1),
            box=box_style,
        )


def render_summary(
    *,
    target: str,
    output_dir: str,
    findings: list,
    hosts: int,
    elapsed: str,
    stream: TextIO | None = None,
) -> None:
    configure_terminal()
    try:
        from rich import box
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text
    except Exception:
        out = _out(stream)
        out.write(f"\n  scan complete  {target}  hosts={hosts}  findings={len(findings)}\n  {output_dir}\n")
        out.write(f"  owner {OWNER}  {GITHUB}\n")
        return

    console = _console(stream, force=stream is not None)
    box_style = box.ASCII if not unicode_ok() else box.SQUARE
    table = Table(expand=True, box=None, show_header=True, header_style="bold cyan")
    table.add_column("lvl", width=10)
    table.add_column("code", width=6)
    table.add_column("url")
    table.add_column("type", width=22)
    table.add_column("conf", width=6, justify="right")
    visible = [
        f
        for f in findings
        if getattr(f, "level", "") not in {"IGNORE"}
        and not (getattr(f, "level", "") == "LOW" and getattr(f, "status", None) not in (401, 403))
    ]
    if not visible:
        table.add_row("-", "-", "no medium+ panels (see reports for LOW/soft-404)", "-", "-")
    else:
        for item in visible[:20]:
            table.add_row(
                str(item.level),
                str(item.status or "-"),
                item.url,
                item.type,
                str(item.confidence),
            )

    console.print()
    console.print(
        Panel(
            table,
            title=f"[bold green]scan complete[/]  [dim]{target}[/]",
            subtitle=f"[dim]hosts {hosts}  |  {elapsed}  |  {output_dir}[/]\n[dim]owner {OWNER}  |  {GITHUB}[/]",
            border_style="green",
            box=box_style,
        )
    )
    console.print(Text.from_markup(f"  [dim]full log[/]  {os.path.join(output_dir, 'all.txt')}\n"))
