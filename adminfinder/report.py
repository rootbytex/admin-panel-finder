from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from html import escape
from typing import Any, Optional

from colorama import Fore, Style, init as colorama_init

from .baseline import looks_like_404_title
from .models import ConfidenceLevel, PanelFinding, ProbeResult, ScanResult

log = logging.getLogger("adminfinder.report")

_UNSAFE_DIR = re.compile(r'[<>:"/\\|?*]+')


def safe_target_name(domain: str) -> str:
    value = (domain or "scan").strip().lower()
    value = _UNSAFE_DIR.sub("_", value)
    value = value.strip(" .")
    return value or "scan"


def target_output_dir(base: str, domain: str) -> str:
    return os.path.join(base or "results", safe_target_name(domain))


def probe_status_key(probe: ProbeResult) -> str:
    if probe.status in (200, 201, 204) and looks_like_404_title(probe.title):
        return "SOFT404"
    if probe.status is not None:
        return str(int(probe.status))
    error = str(probe.error or "")
    if error.startswith("timeout"):
        return "TIMEOUT"
    if error:
        return "HATA"
    return "UNKNOWN"


def probe_result_line(probe: ProbeResult, method: str = "GET") -> str:
    key = probe_status_key(probe)
    parts = [method, probe.url, "->", key]
    if probe.location:
        parts.extend(["Location:", probe.location])
    if probe.title:
        parts.extend(["|", probe.title.replace("\n", " ").strip()[:120]])
    return " ".join(parts)


class StatusLog:
    """Write HTTP results into all.txt and per-status files (200.txt, 404.txt, ...)."""

    def __init__(self, output_dir: str) -> None:
        self.output_dir = output_dir
        self._lock = threading.Lock()
        self._all: list[str] = []
        self._seen: set[str] = set()
        self._by_code: dict[str, list[str]] = {}
        self._pending: list[tuple[str, str]] = []
        self._last_flush = time.monotonic()
        os.makedirs(self.output_dir, exist_ok=True)
        self._all_path = os.path.join(self.output_dir, "all.txt")
        with open(self._all_path, "w", encoding="utf-8") as handle:
            handle.write("# Tum HTTP istekleri\n")

    def record(self, probe: ProbeResult, method: str = "GET") -> None:
        if probe.error in {"cancelled", "duplicate"}:
            return
        code = probe_status_key(probe)
        line = probe_result_line(probe, method)
        with self._lock:
            if line in self._seen:
                return
            self._seen.add(line)
            self._all.append(line)
            self._by_code.setdefault(code, []).append(line)
            self._pending.append((code, line))
            if len(self._pending) >= 16 or (time.monotonic() - self._last_flush) >= 0.35:
                self._flush_unlocked()

    def _flush_unlocked(self) -> None:
        if not self._pending:
            return
        grouped: dict[str, list[str]] = {}
        for code, line in self._pending:
            grouped.setdefault(code, []).append(line)
        self._pending.clear()
        self._last_flush = time.monotonic()
        with open(self._all_path, "a", encoding="utf-8") as handle:
            for lines in grouped.values():
                handle.write("\n".join(lines) + "\n")
        for code, lines in grouped.items():
            code_path = os.path.join(self.output_dir, f"{code}.txt")
            exists = os.path.isfile(code_path)
            with open(code_path, "a", encoding="utf-8") as handle:
                if not exists:
                    handle.write(f"# HTTP {code}\n")
                handle.write("\n".join(lines) + "\n")

    def flush(self) -> None:
        with self._lock:
            self._flush_unlocked()

    def finalize(self) -> dict[str, str]:
        os.makedirs(self.output_dir, exist_ok=True)
        with self._lock:
            self._flush_unlocked()
            with open(self._all_path, "w", encoding="utf-8") as handle:
                handle.write("# Tum HTTP istekleri\n")
                for line in self._all:
                    handle.write(line + "\n")
            written = {"all": self._all_path}
            for code, lines in sorted(self._by_code.items(), key=lambda item: item[0]):
                path = os.path.join(self.output_dir, f"{code}.txt")
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(f"# HTTP {code}\n")
                    for line in lines:
                        handle.write(line + "\n")
                written[code] = path
        return written


LEVEL_COLOR = {
    ConfidenceLevel.CONFIRMED.value: Fore.GREEN,
    ConfidenceLevel.HIGH.value: Fore.LIGHTGREEN_EX,
    ConfidenceLevel.MEDIUM.value: Fore.YELLOW,
    ConfidenceLevel.LOW.value: Fore.CYAN,
    ConfidenceLevel.IGNORE.value: Fore.WHITE,
}


class ReportEngine:
    def __init__(
        self,
        output_dir: str,
        status_log: Optional[StatusLog] = None,
        previous_path: Optional[str] = None,
        scan_history: bool = True,
    ) -> None:
        self.output_dir = output_dir
        self.status_log = status_log
        self.previous_path = previous_path
        self.scan_history = scan_history
        colorama_init()
        os.makedirs(self.output_dir, exist_ok=True)

    def print_finding(self, finding: PanelFinding) -> None:
        if finding.level == ConfidenceLevel.IGNORE.value:
            return
        if finding.level == ConfidenceLevel.LOW.value and finding.status not in (401, 403):
            return
        color = LEVEL_COLOR.get(finding.level, Fore.WHITE)
        print(
            f"{color}[{finding.level}]{Style.RESET_ALL} {finding.status}  {finding.url}  "
            f"{finding.type}  ({finding.confidence})"
        )

    def write(self, result: ScanResult) -> dict[str, str]:
        os.makedirs(self.output_dir, exist_ok=True)
        paths = {
            "admin_txt": os.path.join(self.output_dir, "admin_panels.txt"),
            "admin_json": os.path.join(self.output_dir, "admin_panels.json"),
            "hosts": os.path.join(self.output_dir, "discovered_hosts.txt"),
            "services": os.path.join(self.output_dir, "open_services.txt"),
            "oos": os.path.join(self.output_dir, "out_of_scope.txt"),
            "errors": os.path.join(self.output_dir, "errors.log"),
            "summary": os.path.join(self.output_dir, "summary.json"),
        }
        visible = [f for f in result.findings if f.level != ConfidenceLevel.IGNORE.value]
        previous: list = []
        if self.scan_history:
            from .history import load_findings

            hist_path = self.previous_path or paths["admin_json"]
            if os.path.isfile(hist_path):
                previous = load_findings(hist_path)
        with open(paths["admin_txt"], "w", encoding="utf-8") as handle:
            for finding in visible:
                handle.write(
                    f"[{finding.level}] {finding.url} [{finding.type}] "
                    f"status={finding.status} confidence={finding.confidence} "
                    f"tech={finding.technology or finding.cms} source={finding.discovery_source}\n"
                )
                details = finding.evidence_detail or finding.evidence
                for item in details:
                    handle.write(f"  - {item}\n")
                if finding.redirect_chain:
                    handle.write(f"  redirect: {' -> '.join(finding.redirect_chain)}\n")
                handle.write("\n")
        payload = [f.to_dict() for f in visible]
        _write_json(paths["admin_json"], payload)
        with open(paths["hosts"], "w", encoding="utf-8") as handle:
            for host in result.hosts:
                ips = ",".join(host.ips)
                handle.write(
                    f"{host.hostname}\tsource={host.source}\tconfidence={host.confidence:.0f}"
                    f"\twildcard={host.wildcard}\tips={ips}\t"
                    f"first_seen={host.first_seen}\tlast_seen={host.last_seen}\n"
                )
        with open(paths["services"], "w", encoding="utf-8") as handle:
            for svc in result.services:
                handle.write(
                    f"{svc.scheme}://{svc.host}:{svc.port}\tstatus={svc.status}\t"
                    f"server={svc.server}\ttitle={svc.title}\t"
                    f"location={svc.location or ''}\n"
                )
        with open(paths["oos"], "w", encoding="utf-8") as handle:
            handle.write("# DISCOVERED_OUT_OF_SCOPE\n")
            for rec in result.out_of_scope:
                handle.write(
                    f"{rec.hostname}\tsource={rec.source}\treason={rec.reason}"
                    f"\turl={rec.url or ''}\tlocation={rec.location or ''}\n"
                )
        with open(paths["errors"], "a", encoding="utf-8") as handle:
            for err in result.errors:
                handle.write(f"{err}\n")
        summary = build_summary(result, visible)
        if self.scan_history:
            from .history import compare_scans, write_comparison

            comparison = compare_scans(previous, visible)
            paths["comparison"] = write_comparison(self.output_dir, comparison)
            summary["comparison"] = comparison.get("counts") or {}
        _write_json(paths["summary"], summary)
        if self.status_log is not None:
            status_paths = self.status_log.finalize()
            paths.update({f"http_{key}": value for key, value in status_paths.items()})
        paths["csv"] = os.path.join(self.output_dir, "admin_panels.csv")
        _write_csv(paths["csv"], visible)
        paths["html"] = os.path.join(self.output_dir, "report.html")
        _write_html(paths["html"], result, visible)
        return paths


def build_summary(result: ScanResult, visible: list[PanelFinding]) -> dict[str, Any]:
    levels: dict[str, int] = {}
    for finding in visible:
        levels[finding.level] = levels.get(finding.level, 0) + 1
    return {
        "root": result.root,
        "started": result.started,
        "finished": result.finished,
        "hosts_discovered": len(result.hosts),
        "out_of_scope": len(result.out_of_scope),
        "services": len(result.services),
        "findings": len(visible),
        "confirmed": levels.get(ConfidenceLevel.CONFIRMED.value, 0),
        "high": levels.get(ConfidenceLevel.HIGH.value, 0),
        "medium": levels.get(ConfidenceLevel.MEDIUM.value, 0),
        "low": levels.get(ConfidenceLevel.LOW.value, 0),
        "wildcard_dns": result.wildcard_detected,
        "axfr_success": result.axfr_success,
        "levels": levels,
    }


def _write_csv(path: str, findings: list[PanelFinding]) -> None:
    import csv

    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "url",
                "status",
                "type",
                "technology",
                "confidence",
                "confidence_level",
                "level",
                "cms",
                "title",
                "server",
                "waf",
                "discovery_source",
                "evidence",
            ]
        )
        for item in findings:
            writer.writerow(
                [
                    item.url,
                    item.status or "",
                    item.type,
                    item.technology or item.cms,
                    item.confidence,
                    item.level,
                    item.level,
                    item.cms,
                    item.title,
                    item.server,
                    item.waf,
                    item.discovery_source,
                    "|".join(item.evidence),
                ]
            )


def _write_html(path: str, result: ScanResult, findings: list[PanelFinding]) -> None:
    confirmed = sum(1 for i in findings if i.level in (ConfidenceLevel.CONFIRMED.value, ConfidenceLevel.HIGH.value) and i.status in (200, 201))
    potential = sum(1 for i in findings if i.status in (200, 201, 401, 403) and i.level != ConfidenceLevel.IGNORE.value)
    n401 = sum(1 for i in findings if i.status == 401)
    n403 = sum(1 for i in findings if i.status == 403)
    n404 = sum(1 for i in findings if i.status == 404)
    high = sum(1 for i in findings if i.level in (ConfidenceLevel.CONFIRMED.value, ConfidenceLevel.HIGH.value))
    medium = sum(1 for i in findings if i.level == ConfidenceLevel.MEDIUM.value)
    low = sum(1 for i in findings if i.level == ConfidenceLevel.LOW.value)
    techs: dict[str, int] = {}
    for item in findings:
        name = item.technology or item.cms or "Unknown"
        techs[name] = techs.get(name, 0) + 1
    tech_html = "".join(
        f"<li>{escape(name)} <span>{count}</span></li>" for name, count in sorted(techs.items(), key=lambda x: -x[1])
    ) or "<li>None</li>"
    cards = f"""
<div class="grid">
  <div class="card"><h3>Total URLs</h3><p>{len(result.services) + len(findings)}</p></div>
  <div class="card"><h3>Confirmed panels</h3><p>{confirmed}</p></div>
  <div class="card"><h3>Potential panels</h3><p>{potential}</p></div>
  <div class="card"><h3>401</h3><p>{n401}</p></div>
  <div class="card"><h3>403</h3><p>{n403}</p></div>
  <div class="card"><h3>404</h3><p>{n404}</p></div>
  <div class="card"><h3>HIGH</h3><p>{high}</p></div>
  <div class="card"><h3>MEDIUM</h3><p>{medium}</p></div>
  <div class="card"><h3>LOW</h3><p>{low}</p></div>
</div>
<h2>Detected technologies</h2>
<ul class="tech">{tech_html}</ul>
"""
    rows = []
    for item in findings:
        evidence = ", ".join(item.evidence) or "-"
        rows.append(
            "<tr>"
            f"<td>{escape(item.level)}</td>"
            f"<td><a href=\"{escape(item.url)}\">{escape(item.url)}</a></td>"
            f"<td>{item.status}</td>"
            f"<td>{escape(item.technology or item.cms or '-')}</td>"
            f"<td>{item.confidence}</td>"
            f"<td>{escape(evidence)}</td>"
            f"<td>{escape(item.discovery_source)}</td>"
            f"<td>{escape(item.type)}</td>"
            "</tr>"
        )
    body = "\n".join(rows) or "<tr><td colspan='8'>No panel findings</td></tr>"
    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Admin Panel Finder {escape(result.root)}</title>
<meta name="description" content="Authorized admin panel finder report for {escape(result.root)}">
<style>
body{{font-family:Segoe UI,sans-serif;background:#0f1419;color:#e7ecf3;margin:24px}}
a{{color:#7dd3fc}} table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #243044;padding:8px;text-align:left;font-size:13px}}
th{{background:#1b2433}} .meta{{opacity:.8;margin-bottom:16px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:18px 0}}
.card{{background:#1b2433;border:1px solid #243044;padding:12px;border-radius:8px}}
.card h3{{margin:0 0 6px;font-size:12px;opacity:.7;font-weight:600}}
.card p{{margin:0;font-size:22px;font-weight:700}}
.tech{{columns:2}} .tech span{{opacity:.6}}
</style></head><body>
<h1>Admin Panel Finder — {escape(result.root)}</h1>
<p class="meta">Hosts: {len(result.hosts)} · Services: {len(result.services)} · Findings: {len(findings)} · {escape(result.started)} → {escape(result.finished)}</p>
<p class="meta">Admin Panel Finder · owner rootbytex · GET/HEAD authorized recon</p>
{cards}
<h2>Panels</h2>
<table>
<thead><tr><th>Level</th><th>URL</th><th>Status</th><th>Technology</th><th>Confidence</th><th>Evidence</th><th>Source</th><th>Type</th></tr></thead>
<tbody>
{body}
</tbody></table>
</body></html>
"""
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(html)


def _write_json(path: str, data: Any) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
