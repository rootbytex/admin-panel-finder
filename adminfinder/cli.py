from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time

from . import __tool_name__, __version__
from .brand import GITHUB, OWNER
from .models import ScanConfig
from .report import ReportEngine, target_output_dir
from .scanner import Scanner
from .target import validate_target


def _parse_exclude(values: list[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values or []:
        for part in str(raw).split(","):
            token = part.strip().lower()
            if token and token not in seen:
                seen.add(token)
                out.append(token)
    return out


def _configure_stdio() -> None:
    from .terminal import configure_terminal

    configure_terminal()


def _disable_tls_warnings() -> None:
    try:
        import urllib3

        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except Exception:
        pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            f"{__tool_name__} — finds admin, login and CMS panels on in-scope hosts. "
            "Passive DNS plus safe GET/HEAD only. No brute-force, no exploits, no credential tests."
        ),
    )
    parser.add_argument("domain", nargs="?", help="Root domain, e.g. example.com")
    parser.add_argument("--scope", dest="scope_file", help="Scope file (one host/pattern per line)")
    parser.add_argument("--threads", type=int, default=64, help="Worker threads (default: 64)")
    parser.add_argument(
        "--host-concurrency",
        type=int,
        default=16,
        help="Max parallel HTTP streams per host (default: 16)",
    )
    parser.add_argument("--rate", type=float, default=80.0, help="Global HTTP requests per second (default: 80)")
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=None,
        dest="rate_limit",
        help="Alias for --rate (requests per second)",
    )
    parser.add_argument("--timeout", type=float, default=2.5, help="TCP/HTTP timeout seconds (default: 2.5)")
    parser.add_argument("--output", default="results", help="Output directory (default: results)")
    parser.add_argument("--json", dest="json_stdout", action="store_true", help="Print findings JSON to stdout")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose logging")
    parser.add_argument("--quiet", "-q", action="store_true", help="Hide live URL/status lines")
    parser.add_argument(
        "--plain",
        action="store_true",
        help="Disable animated TUI (CI / logs)",
    )
    parser.add_argument(
        "--full-ports",
        action="store_true",
        help="Also probe extra high-value ports (Grafana, Jenkins, ...). Hosting panel ports are always checked.",
    )
    parser.add_argument("--resume", action="store_true", help="Skip hosts listed in results/.../state.json")
    parser.add_argument("--only-admin-hosts", action="store_true", help="Scan apex/www plus admin-like hostnames only")
    parser.add_argument("--exclude-cdn", action="store_true", help="Skip cdn/static/assets/img/media hosts")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="LABEL",
        help="Skip host labels (repeat or comma-separated), e.g. --exclude blog,dev",
    )
    parser.add_argument("--proxy", help="HTTP proxy URL, e.g. http://127.0.0.1:8080")
    parser.add_argument("--time-limit", type=float, default=0.0, help="Stop after N seconds (0 = no limit)")
    parser.add_argument("--max-hosts", type=int, default=0, help="Scan at most N in-scope hosts (0 = all)")
    parser.add_argument("--no-ct", dest="ct", action="store_false", help="Disable crt.sh certificate transparency")
    parser.add_argument("--no-wayback", dest="wayback", action="store_false", help="Disable Wayback path discovery")
    parser.add_argument(
        "--framework-detection",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Use CMS/framework fingerprints to pick extra admin paths (default: on)",
    )
    parser.add_argument(
        "--favicon-fingerprint",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Hash favicon.ico and match known panel fingerprints (default: on)",
    )
    parser.add_argument(
        "--search-discovery",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Optional search-engine candidate discovery (in-scope URLs only)",
    )
    parser.add_argument(
        "--js-discovery",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Extract admin/login paths from HTML/JS (bounded, in-scope)",
    )
    parser.add_argument(
        "--scan-history",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Write NEW/CHANGED/REMOVED comparison against the previous scan",
    )
    parser.add_argument("--compare", dest="compare_path", help="JSON file of a previous scan to compare against")
    parser.add_argument("--confidence", dest="confidence_file", help="JSON file with confidence scoring weights")
    parser.add_argument("--language", choices=("tr", "en"), help="UI language (tr/en)")
    parser.set_defaults(ct=True, wayback=True)
    return parser


def setup_logging(verbose: bool, error_log: str) -> None:
    os.makedirs(os.path.dirname(error_log) or ".", exist_ok=True)
    level = logging.DEBUG if verbose else logging.WARNING
    root = logging.getLogger("adminfinder")
    root.setLevel(level)
    root.handlers.clear()
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    stream = logging.StreamHandler(sys.stderr)
    stream.setLevel(level)
    stream.setFormatter(fmt)
    root.addHandler(stream)
    file_handler = logging.FileHandler(error_log, encoding="utf-8")
    file_handler.setLevel(logging.WARNING)
    file_handler.setFormatter(fmt)
    root.addHandler(file_handler)


def _want_tui(args) -> bool:
    if args.plain or args.json_stdout:
        return False
    if os.environ.get("ADMINFINDER_PLAIN"):
        return False
    return bool(getattr(sys.stdout, "isatty", lambda: False)() or getattr(sys.stderr, "isatty", lambda: False)())


def _run_one_scan(args, domain: str, use_tui: bool) -> int:
    from .i18n import t
    from .terminal import python_cmd

    if getattr(args, "rate_limit", None) is not None:
        args.rate = args.rate_limit
    domain, err = validate_target(domain, resolve=True)
    example = t("cli.example", cmd=python_cmd() + " main.py")
    if err:
        print(err, file=sys.stderr)
        print(example, file=sys.stderr)
        return 2
    if not domain:
        print(t("cli.need_domain", cmd=python_cmd() + " main.py"), file=sys.stderr)
        return 2

    output_base = args.output or "results"
    output_dir = target_output_dir(output_base, domain)
    os.makedirs(output_dir, exist_ok=True)
    error_log = os.path.join(output_dir, "errors.log")
    setup_logging(args.verbose, error_log)

    if not use_tui:
        print(
            f"{__tool_name__} v{__version__}  ·  owner {OWNER}  ·  {GITHUB}\n"
            f"{t('cli.authorized')}"
        )
        print(t("cli.target", domain=domain))
        print(t("cli.report_dir", path=os.path.abspath(output_dir)))
        print(
            t(
                "cli.speed",
                threads=args.threads,
                hc=args.host_concurrency,
                rate=f"{args.rate:g}",
                timeout=f"{args.timeout:g}",
            )
        )

    stop = threading.Event()

    def _handle_sigint(signum, frame) -> None:  # type: ignore[no-untyped-def]
        print(f"\n{t('cli.shutdown')}", file=sys.stderr)
        stop.set()

    try:
        signal.signal(signal.SIGINT, _handle_sigint)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handle_sigint)
    except (ValueError, OSError):
        pass

    config = ScanConfig(
        root=domain,
        scope_file=args.scope_file,
        threads=max(1, args.threads),
        host_concurrency=max(1, args.host_concurrency),
        rate=max(0.2, args.rate),
        timeout=max(1.0, args.timeout),
        output_dir=output_dir,
        json_stdout=args.json_stdout,
        verbose=args.verbose,
        live=not args.quiet,
        full_ports=args.full_ports,
        resume=args.resume,
        ct=args.ct,
        wayback=args.wayback,
        only_admin_hosts=args.only_admin_hosts,
        exclude_cdn=args.exclude_cdn,
        exclude=_parse_exclude(args.exclude),
        proxy=(args.proxy or "").strip() or None,
        time_limit=max(0.0, args.time_limit),
        max_hosts=max(0, args.max_hosts),
        max_retries=2,
        framework_detection=bool(getattr(args, "framework_detection", True)),
        favicon_fingerprint=bool(getattr(args, "favicon_fingerprint", True)),
        search_discovery=bool(getattr(args, "search_discovery", False)),
        js_discovery=bool(getattr(args, "js_discovery", True)),
        scan_history=bool(getattr(args, "scan_history", True)),
        confidence_file=(getattr(args, "confidence_file", None) or "").strip() or None,
        compare_path=(getattr(args, "compare_path", None) or "").strip() or None,
    )
    scanner = Scanner(config, stop_event=stop)
    hud = None
    started = time.monotonic()
    if use_tui:
        from .tui import ScanHUD

        hud = ScanHUD(
            target=domain,
            output_dir=os.path.abspath(output_dir),
            http_client=scanner.http.describe(),
        )
        scanner.live.attach_hud(hud)
        hud.start()
    elif not args.quiet:
        print(t("cli.http", client=scanner.http.describe()))
    try:
        result = scanner.run()
    except KeyboardInterrupt:
        stop.set()
        print(f"\n{t('cli.interrupted')}", file=sys.stderr)
        return 130
    finally:
        if hud is not None:
            hud.stop()

    reporter = ReportEngine(
        output_dir,
        status_log=scanner.status_log,
        previous_path=config.compare_path,
        scan_history=config.scan_history,
    )
    paths = reporter.write(result)
    abs_out = os.path.abspath(output_dir)
    elapsed = int(time.monotonic() - started)
    elapsed_txt = f"{elapsed // 60:02d}:{elapsed % 60:02d}"
    if use_tui:
        from .terminal import clear_screen
        from .tui import render_summary

        clear_screen()
        render_summary(
            target=domain,
            output_dir=abs_out,
            findings=result.findings,
            hosts=len(result.hosts),
            elapsed=elapsed_txt,
        )
    else:
        for finding in result.findings:
            reporter.print_finding(finding)
        print(t("cli.reports", path=abs_out))
        print(t("cli.all_requests", path=os.path.join(abs_out, "all.txt")))
        if paths.get("html"):
            print(t("cli.html", path=paths["html"]))
        if paths.get("csv"):
            print(t("cli.csv", path=paths["csv"]))
    if args.json_stdout:
        visible = [f.to_dict() for f in result.findings if f.level != "IGNORE"]
        print(json.dumps(visible, ensure_ascii=False, indent=2))
    if stop.is_set():
        return 130
    return 0


def _pick_index(raw: str, count: int) -> int | None:
    if raw in {"", "0"}:
        return 0
    try:
        pick = int(raw)
    except ValueError:
        return None
    if pick < 1 or pick > count:
        return None
    return pick


def _menu_open_file(path: str) -> None:
    from .i18n import t
    from .terminal import clear_screen
    from .tui import ask_line, print_text_file

    start = 0
    page = 70
    while True:
        clear_screen()
        nxt, total = print_text_file(path, start=start, max_lines=page)
        if nxt >= total:
            ask_line(f"  {t('results.files_back')}")
            return
        raw = ask_line(f"  {t('results.page')}")
        if raw in {"0", "q", "Q"}:
            return
        start = nxt


def _menu_browse_folder(folder: str) -> None:
    from .i18n import t
    from .terminal import clear_screen
    from .tui import ask_line, list_report_files, print_file_list

    while True:
        clear_screen()
        files = list_report_files(folder)
        print_file_list(folder, files)
        if not files:
            ask_line(f"  {t('enter.back')}")
            return
        raw = ask_line(f"  {t('results.file_pick')}")
        pick = _pick_index(raw, len(files))
        if pick is None:
            print(f"  {t('settings.invalid')}")
            ask_line(f"  {t('enter.continue')}")
            continue
        if pick == 0:
            return
        _menu_open_file(files[pick - 1][1])


def _menu_view_results(output_base: str) -> None:
    from .i18n import t
    from .terminal import clear_screen
    from .tui import ask_line, list_result_dirs, print_folder_list

    while True:
        clear_screen()
        items = list_result_dirs(output_base)
        print_folder_list(items)
        if not items:
            ask_line(f"  {t('enter.menu')}")
            return
        raw = ask_line(f"  {t('results.folder_pick')}")
        pick = _pick_index(raw, len(items))
        if pick is None:
            print(f"  {t('settings.invalid')}")
            ask_line(f"  {t('enter.continue')}")
            continue
        if pick == 0:
            return
        _menu_browse_folder(items[pick - 1][1])


def _edit_setting(args, spec: dict) -> None:
    from .i18n import t
    from .settings import apply_to_args, format_value, parse_input, save_settings, snapshot, spec_label

    current = snapshot(args)[spec["key"]]
    shown = format_value(spec["key"], current)
    if spec["kind"] == "bool":
        apply_to_args(args, spec["key"], not bool(current))
        save_settings(args)
        return
    if spec["kind"] == "lang":
        from .settings import cycle_language

        cycle_language(args)
        save_settings(args)
        return
    from .tui import ask_line

    typed = ask_line(t("settings.new_value", label=spec_label(spec), shown=shown))
    if not typed.strip():
        return
    value = parse_input(spec, typed, current)
    if value is None:
        print(f"  {t('settings.bad_value')}")
        ask_line(f"  {t('enter.continue')}")
        return
    apply_to_args(args, spec["key"], value)
    save_settings(args)


def _menu_advanced_settings(args) -> None:
    from .i18n import t
    from .settings import SPECS, save_settings, setting_rows
    from .terminal import clear_screen
    from .tui import ask_line, print_settings_screen

    while True:
        clear_screen()
        print_settings_screen(
            setting_rows(args),
            title=t("settings.adv_title"),
            subtitle=t("settings.adv_sub"),
            extras=[("0", t("results.adv_back"))],
        )
        raw = ask_line(f"  {t('settings.adv_pick')}")
        if raw in {"", "0"}:
            return
        pick = _pick_index(raw, len(SPECS))
        if pick is None or pick == 0:
            print(f"  {t('settings.invalid')}")
            ask_line(f"  {t('enter.continue')}")
            continue
        _edit_setting(args, SPECS[pick - 1])
        save_settings(args)


def _menu_settings(args) -> None:
    from .i18n import t
    from .settings import (
        SIMPLE_SPECS,
        apply_defaults,
        cycle_speed_profile,
        save_settings,
        simple_rows,
    )
    from .terminal import clear_screen
    from .tui import ask_line, print_settings_screen

    while True:
        clear_screen()
        print_settings_screen(
            simple_rows(args),
            title=t("settings.title"),
            subtitle=t("settings.subtitle"),
            extras=[
                ("A", t("settings.advanced")),
                ("R", t("settings.reset")),
                ("0", t("settings.back")),
            ],
        )
        raw = ask_line(f"  {t('settings.pick')}")
        if raw in {"", "0"}:
            return
        if raw.lower() in {"r", "reset", "sifirla"}:
            apply_defaults(args)
            save_settings(args)
            continue
        if raw.lower() in {"a", "g"}:
            _menu_advanced_settings(args)
            continue
        pick = _pick_index(raw, len(SIMPLE_SPECS))
        if pick is None or pick == 0:
            print(f"  {t('settings.invalid')}")
            ask_line(f"  {t('enter.continue')}")
            continue
        spec = SIMPLE_SPECS[pick - 1]
        if spec["kind"] == "profile":
            cycle_speed_profile(args)
            save_settings(args)
            continue
        if spec["kind"] == "lang":
            from .settings import cycle_language

            cycle_language(args)
            save_settings(args)
            continue
        _edit_setting(args, spec)


def _menu_upgrade() -> None:
    from .i18n import t
    from .terminal import clear_screen
    from .tui import ask_line, print_banner
    from .updater import update_from_github

    clear_screen()
    print_banner(compact=True)
    print(f"  {t('upgrade.title')}")
    print(f"  {t('upgrade.hint')}")
    print(f"  {t('upgrade.running')}")
    ok, message = update_from_github()
    if ok:
        lowered = (message or "").lower()
        if "already up to date" in lowered or "already up-to-date" in lowered:
            print(f"  {t('upgrade.already')}")
        else:
            print(f"  {t('upgrade.ok')}")
        if message:
            print(f"  {message[:400]}")
    else:
        print(f"  {t('upgrade.fail', err=message[:240])}")
    ask_line(f"  {t('enter.menu')}")


def _menu_language(args, *, force: bool = False, required: bool = False, show_banner: bool = True) -> str:
    from .i18n import get_language, set_language, t
    from .settings import save_settings
    from .terminal import clear_screen
    from .tui import ask_line, print_banner

    lang = get_language()
    while True:
        if show_banner:
            clear_screen()
            print_banner(compact=False)
        print()
        print(f"  {t('lang.title')}")
        print(f"  {t('lang.ask')}")
        print()
        print(f"    [1]  {t('lang.tr')}")
        print(f"    [2]  {t('lang.en')}")
        print()
        try:
            raw = ask_line("  1/2: ")
        except KeyboardInterrupt:
            if required:
                raise
            raw = ""
        choice = (raw or "").strip().lower()
        if choice in {"2", "en", "english"}:
            lang = set_language("en")
            break
        if choice in {"1", "tr", "turkce", "turkish", "türkçe"}:
            lang = set_language("tr")
            break
        if not required and not force:
            lang = get_language()
            break
        print(f"  {t('lang.need')}")
        show_banner = True
    args.language = lang
    save_settings(args)
    print(f"  {t('lang.saved', lang=lang)}")
    if force:
        ask_line(f"  {t('enter.menu')}")
    return lang


def _ensure_language(args, use_tui: bool, argv: list[str] | None = None) -> None:
    from .i18n import set_language
    from .settings import cli_overrides, language_initialized

    locked = "language" in cli_overrides(argv or [])
    if locked and getattr(args, "language", None):
        set_language(args.language)
        return
    if language_initialized():
        set_language(getattr(args, "language", None) or "tr")
        return
    if use_tui:
        args.language = _menu_language(args, force=False, required=True, show_banner=False)
        return
    args.language = "tr"
    set_language("tr")


def _menu_loop(args, use_tui: bool) -> int:
    from .i18n import t
    from .settings import settings_summary
    from .tui import ask_line, ask_target, show_menu

    while True:
        show_menu(summary=settings_summary(args))
        try:
            choice = ask_line("")
        except KeyboardInterrupt:
            print(f"\n  {t('menu.bye')}")
            return 0
        if choice in {"0", "q", "Q", "exit", "cikis"}:
            print(f"  {t('menu.bye')}")
            return 0
        if choice == "1":
            domain = ask_target()
            if not domain:
                continue
            scan_tui = bool(use_tui) and not bool(args.quiet)
            code = _run_one_scan(args, domain, scan_tui)
            if code == 2:
                ask_line(f"  {t('enter.menu')}")
                continue
            if code not in (0, 130):
                return code
            ask_line(f"  {t('enter.menu')}")
            continue
        if choice == "2":
            _menu_view_results(args.output or "results")
            continue
        if choice == "3":
            _menu_settings(args)
            continue
        if choice == "4":
            _menu_upgrade()
            continue
        if choice == "5":
            _menu_language(args, force=True, show_banner=True)
            continue
        print(f"  {t('menu.invalid')}")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except KeyboardInterrupt:
        return 130


def _main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    _disable_tls_warnings()
    parser = build_parser()
    args = parser.parse_args(argv)
    from .settings import apply_saved_settings

    tokens = argv if argv is not None else sys.argv[1:]
    apply_saved_settings(args, tokens)
    use_tui = _want_tui(args)

    domain = (args.domain or "").strip()
    if use_tui:
        from .tui import play_intro

        play_intro(animated=True)
        _ensure_language(args, use_tui, tokens)
        if not domain:
            return _menu_loop(args, use_tui=True)
    else:
        _ensure_language(args, use_tui, tokens)
        if not domain:
            try:
                domain = input("Domain: ").strip()
            except (EOFError, UnicodeDecodeError):
                domain = ""
            if not domain:
                from .i18n import t
                from .terminal import python_cmd

                print(t("cli.need_domain", cmd=python_cmd() + " main.py"), file=sys.stderr)
                return 2
    return _run_one_scan(args, domain, use_tui and not bool(args.quiet))
