from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout, as_completed
from typing import Optional
from urllib.parse import urljoin, urlparse

from .baseline import Soft404Detector, looks_like_404_title
from .cert_engine import CertificateDiscovery
from .cms import CMSDetector, CMSResult
from .constants import (
    FALLBACK_PORTS,
    FAST_PORTS,
    HIGH_VALUE_PORTS,
    HOST_PRIORITY_LABELS,
    HOSTING_PANEL_PORTS,
    PANEL_HINT_PORTS,
    PORT_SCHEMES,
)
from .correlation import CorrelationEngine
from .dns_engine import DNSDiscovery
from .endpoint_discovery import EndpointDiscovery
from .favicon import FaviconFingerprinter, icon_url_from
from .html_analyzer import HTMLAnalysis, HTMLAnalyzer
from .http_engine import HTTPProbe, signature_key
from .js_analyzer import JSAnalyzer
from .models import (
    Baseline,
    HostRecord,
    PanelFinding,
    ProbeResult,
    ScanConfig,
    ScanResult,
    ServiceRecord,
    utc_now,
)
from .passive import fetch_crt_hosts, fetch_wayback_paths
from .path_discovery import PathDiscovery
from .smart_path import expand_from_bases, is_expandable_base, path_key as smart_key
from .port_probe import PortProbe
from .progress import LiveDisplay
from .rate_limit import HostLimiter, RateLimiter
from .redirect import RedirectAnalyzer, canonical_host_redirect, follow_in_scope
from .scope import ScopeEngine, normalize_hostname
from .search_discovery import fetch_search_paths
from .util import canonical_url, header_get, hostname_from_url, origin_url, scan_key

log = logging.getLogger("adminfinder.scanner")

ROBOTS_PATH_RE = re.compile(r"^(?:disallow|allow|sitemap)\s*:\s*(\S+)", re.I | re.M)
SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<]+)\s*</loc>", re.I)
CDN_LABELS = frozenset({"cdn", "static", "assets", "img", "images", "media", "css", "fonts", "js"})


class Scanner:
    def __init__(self, config: ScanConfig, stop_event: threading.Event | None = None) -> None:
        self.config = config
        self.stop = stop_event or threading.Event()
        self.scope = ScopeEngine.default_for(config.root)
        if config.scope_file:
            self.scope.load_file(config.scope_file)
        log_path = None
        status_log = None
        if config.output_dir:
            import os

            os.makedirs(config.output_dir, exist_ok=True)
            log_path = os.path.join(config.output_dir, "http_requests.txt")
            from .report import StatusLog

            status_log = StatusLog(config.output_dir)
        self.status_log = status_log
        self.live = LiveDisplay(
            enabled=config.live,
            log_path=log_path,
            status_log=status_log,
            verbose_dns=config.verbose,
            verbose_http=config.verbose,
        )
        self.rate = RateLimiter(config.rate)
        self.hosts_limit = HostLimiter(config.host_concurrency)
        self.http = HTTPProbe(
            self.rate,
            self.hosts_limit,
            timeout=config.timeout,
            max_retries=config.max_retries,
            max_body=config.max_body,
            stop_event=self.stop,
            live=self.live,
            proxy=config.proxy,
            connect_timeout=min(1.4, config.timeout),
            http_client=config.http_client,
            http3=config.http3,
            impersonate=config.impersonate,
        )
        self.ports = PortProbe(timeout=min(1.2, config.timeout), workers=24)
        self.certs = CertificateDiscovery(self.scope, timeout=config.timeout)
        self.html = HTMLAnalyzer()
        self.js = JSAnalyzer(self.scope)
        self.paths = PathDiscovery()
        self.cms = CMSDetector()
        self.soft404 = Soft404Detector()
        self.redirects = RedirectAnalyzer(self.scope)
        self.correlate = CorrelationEngine(confidence_file=config.confidence_file)
        self.favicons = FaviconFingerprinter()
        self._search_paths: list[str] = []
        self._lock = threading.Lock()
        self._errors: list[str] = []
        self._findings: list[PanelFinding] = []
        self._services: list[ServiceRecord] = []
        self._baselines: dict[str, Baseline] = {}
        self._sig_index: dict[str, str] = {}
        self._wildcard_http_hash: dict[str, str] = {}
        self._https_ok: set[str] = set()
        self._url_seen: set[str] = set()
        self._wayback_paths: list[str] = []
        self._resume_hosts: set[str] = set()
        self._hosts_claimed: set[str] = set()
        self._deadline = (time.monotonic() + config.time_limit) if config.time_limit else 0.0
        self._cert_seen: set[str] = set()
        self._redirect_alias: set[str] = set()

    def run(self) -> ScanResult:
        root = normalize_hostname(self.config.root)
        result = ScanResult(root=root, started=utc_now())
        try:
            self._load_resume()
            dns = DNSDiscovery(self.scope, timeout=self.config.timeout, threads=min(self.config.threads, 48))
            dns.on_host = self._on_dns_host
            dns.on_progress = self.live.phase
            dns.on_tick = self.live.tick
            passive_timeout = 5.0
            passive = ThreadPoolExecutor(max_workers=2)
            try:
                crt_f = (
                    passive.submit(fetch_crt_hosts, root, passive_timeout) if self.config.ct else None
                )
                wb_f = (
                    passive.submit(fetch_wayback_paths, root, passive_timeout)
                    if self.config.wayback
                    else None
                )
                self.live.phase(f"Alt alan adi taramasi: {root}")
                dns.discover(root)
                if crt_f is not None:
                    try:
                        names = crt_f.result(timeout=1.0) or []
                        for name in names:
                            dns.add_host(name, source="crt.sh", confidence=72)
                        if names:
                            self.live.phase(f"crt.sh host: {len(names)}")
                    except FutureTimeout:
                        self.live.phase("crt.sh atlandi (gecikti)")
                    except Exception as extra:
                        self.live.phase(f"crt.sh atlandi: {extra}")
                if wb_f is not None:
                    try:
                        self._wayback_paths = wb_f.result(timeout=1.0) or []
                        if self._wayback_paths:
                            self.live.phase(f"Wayback path: {len(self._wayback_paths)}")
                    except FutureTimeout:
                        self.live.phase("Wayback atlandi (gecikti)")
                    except Exception as extra:
                        self.live.phase(f"Wayback atlandi: {extra}")
            finally:
                passive.shutdown(wait=False, cancel_futures=True)
            hosts = dns.hosts
            self.live.phase(f"Kapsam ici host: {len(hosts)}")
            if self.config.search_discovery:
                try:
                    self._search_paths = fetch_search_paths(root, self.scope, timeout=min(6.0, self.config.timeout + 3))
                    if self._search_paths:
                        self.live.phase(f"search-discovery path: {len(self._search_paths)}")
                except Exception as extra:
                    self._search_paths = []
                    self.live.phase(f"search-discovery atlandi: {extra}")
            result.wildcard_detected = dns.wildcard_detected
            result.wildcard_ips = sorted(dns.wildcard_ips)
            result.axfr_success = dns.axfr_success
            if dns.wildcard_detected and dns.wildcard_probe_host:
                self._capture_wildcard_http(dns.wildcard_probe_host)

            pending = self._prioritize_hosts(list(hosts.values()), root)
            pending = self._dedupe_hosts([h for h in pending if not self._skip_host(h)])
            if self.config.max_hosts > 0:
                pending = pending[: self.config.max_hosts]
            scanned_hosts: set[str] = set(self._resume_hosts)
            self._hosts_claimed.update(scanned_hosts)
            round_id = 0
            while pending and round_id < 3 and not self.stop.is_set() and not self._timed_out():
                round_id += 1
                batch = [h for h in pending if h.hostname not in scanned_hosts]
                pending = []
                new_hosts = self._scan_host_batch(batch, dns, scanned_hosts)
                extra: list[HostRecord] = []
                for host in new_hosts:
                    if host.hostname not in scanned_hosts and not self._skip_host(host):
                        extra.append(host)
                pending = self._dedupe_hosts(extra)
            result.hosts = list(dns.hosts.values())
            result.services = list(self._services)
            result.findings = self.correlate.merge(self._findings)
            result.out_of_scope = list(self.scope.out_of_scope)
            result.errors = list(self._errors)
            result.wildcard_detected = dns.wildcard_detected
            result.axfr_success = dns.axfr_success
            self._save_resume(scanned_hosts)
        except Exception as exc:
            self._error(f"scan aborted: {exc}")
            result.errors = list(self._errors)
            result.hosts = result.hosts or []
            log.exception("scan failed")
        finally:
            result.finished = utc_now()
            if self.status_log is not None:
                self.status_log.flush()
            self.live.finish()
            self.http.close()
        return result

    def _on_dns_host(self, record: HostRecord) -> None:
        self.live.dns(record.hostname, record.ips, wildcard=record.wildcard)

    def _prioritize_hosts(self, hosts: list[HostRecord], root: str) -> list[HostRecord]:
        rank = {label: idx for idx, label in enumerate(HOST_PRIORITY_LABELS)}

        def key(item: HostRecord) -> tuple[int, str]:
            if item.hostname == root:
                return (0, "0")
            if item.hostname == f"www.{root}":
                return (0, "1")
            label = item.hostname.split(".")[0]
            if label in rank:
                return (1 + rank[label], item.hostname)
            blob = item.hostname
            if any(token in blob for token in HOST_PRIORITY_LABELS):
                return (40, item.hostname)
            return (80, item.hostname)

        return sorted(hosts, key=key)

    def _timed_out(self) -> bool:
        return bool(self._deadline) and time.monotonic() >= self._deadline

    def _skip_host(self, host: HostRecord) -> bool:
        name = host.hostname.lower()
        label = name.split(".")[0]
        dotted = f".{name}."
        for token in self.config.exclude or []:
            token = (token or "").strip().lower()
            if not token:
                continue
            if label == token or name.startswith(token + ".") or f".{token}." in dotted:
                return True
        if self.config.exclude_cdn and (
            label in CDN_LABELS or any(f".{token}." in dotted or name.startswith(token + ".") for token in CDN_LABELS)
        ):
            return True
        if self.config.only_admin_hosts:
            root = normalize_hostname(self.config.root)
            if name == root or label == "www":
                return False
            return label not in HOST_PRIORITY_LABELS and not any(
                name.startswith(f"{token}.") for token in HOST_PRIORITY_LABELS
            )
        return False

    def _want_robots(self, host: HostRecord) -> bool:
        root = normalize_hostname(self.config.root)
        name = host.hostname.lower()
        if name == root or name == f"www.{root}":
            return True
        return name.split(".")[0] in HOST_PRIORITY_LABELS

    @staticmethod
    def _order_ports(opened: list[int]) -> list[int]:
        preferred = (443, 80)
        ordered: list[int] = []
        for port in preferred:
            if port in opened:
                ordered.append(port)
        for port in opened:
            if port not in ordered:
                ordered.append(port)
        return ordered

    def _state_path(self) -> str:
        return os.path.join(self.config.output_dir or "results", "state.json")

    def _load_resume(self) -> None:
        if not self.config.resume:
            return
        path = self._state_path()
        if not os.path.isfile(path):
            return
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            hosts = data.get("scanned_hosts") or []
            self._resume_hosts = {str(h).lower() for h in hosts}
            self._hosts_claimed.update(self._resume_hosts)
            self.live.phase(f"Resume: {len(self._resume_hosts)} host atlandi")
        except Exception as exc:
            self._error(f"resume: {exc}")

    def _save_resume(self, scanned: set[str]) -> None:
        if not self.config.output_dir:
            return
        payload = {"root": self.config.root, "scanned_hosts": sorted(scanned), "updated": utc_now()}
        try:
            with open(self._state_path(), "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2)
        except OSError:
            pass

    def _mark_url(self, url: str) -> bool:
        key = scan_key(url)
        with self._lock:
            if key in self._url_seen:
                return False
            self._url_seen.add(key)
        return True

    @staticmethod
    def _dedupe_hosts(hosts: list[HostRecord]) -> list[HostRecord]:
        seen: set[str] = set()
        unique: list[HostRecord] = []
        for host in hosts:
            name = host.hostname.lower()
            if name in seen:
                continue
            seen.add(name)
            unique.append(host)
        return unique

    def _claim_host(self, hostname: str) -> bool:
        name = (hostname or "").lower()
        with self._lock:
            if name in self._hosts_claimed:
                return False
            self._hosts_claimed.add(name)
            return True

    def _scan_host_batch(
        self,
        batch: list[HostRecord],
        dns: DNSDiscovery,
        scanned_hosts: set[str],
    ) -> list[HostRecord]:
        discovered: list[HostRecord] = []
        batch = self._dedupe_hosts(batch)
        if not batch:
            return discovered
        workers = max(1, min(self.config.threads, max(1, len(batch))))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(self._scan_host, host, dns): host for host in batch}
            for future in as_completed(futures):
                host = futures[future]
                scanned_hosts.add(host.hostname)
                self._save_resume(scanned_hosts)
                try:
                    extra = future.result()
                    discovered.extend(extra)
                except Exception as exc:
                    self._error(f"{host.hostname}: {exc}")
                if self.stop.is_set() or self._timed_out():
                    break
        return discovered

    def _scan_host(self, host: HostRecord, dns: DNSDiscovery) -> list[HostRecord]:
        found: list[HostRecord] = []
        if self.stop.is_set() or self._timed_out():
            return found
        if not self._claim_host(host.hostname):
            return found
        if host.wildcard and self._looks_like_wildcard_vhost(host.hostname):
            log.info("Skipping wildcard lookalike host %s", host.hostname)
            return found
        self.live.phase(f"Port taraniyor: {host.hostname}")
        open_ports = self._order_ports(self._open_ports_for(host))
        if not open_ports:
            self.live.phase(f"{host.hostname}: acik HTTP portu yok")
            return found
        self.live.phase(f"HTTP taramasi: {host.hostname} portlar={open_ports}")
        for port in open_ports:
            schemes = PORT_SCHEMES.get(port)
            if not schemes:
                schemes = ("https",) if int(port) in {443, 8443, 9443, 2083, 2087, 2096} else ("http",)
            for scheme in schemes:
                if self.stop.is_set() or self._timed_out():
                    return found
                if scheme == "http" and port == 80 and host.hostname in self._https_ok:
                    continue
                try:
                    extra = self._scan_service(host, scheme, port, dns)
                    found.extend(extra)
                except Exception as exc:
                    self._error(f"{scheme}://{host.hostname}:{port}: {exc}")
        return found

    def _open_ports_for(self, host: HostRecord) -> list[int]:
        name = host.hostname.lower()
        if self.config.full_ports:
            wanted = list(dict.fromkeys((80, 443, *HIGH_VALUE_PORTS)))
            return self.ports.probe(host.hostname, wanted, stop_event=self.stop)
        wanted = list(FAST_PORTS)
        wanted.extend(HOSTING_PANEL_PORTS)
        for hint, extra in PANEL_HINT_PORTS.items():
            if hint in name:
                wanted.extend(extra)
        if "webmail" in name or name.startswith("mail"):
            wanted.extend([2095, 2096])
        opened = self.ports.probe(host.hostname, list(dict.fromkeys(wanted)), stop_event=self.stop)
        if opened:
            return opened
        return self.ports.probe(host.hostname, FALLBACK_PORTS, stop_event=self.stop)

    def _scan_service(
        self,
        host: HostRecord,
        scheme: str,
        port: int,
        dns: DNSDiscovery,
    ) -> list[HostRecord]:
        extra_hosts: list[HostRecord] = []
        if self.stop.is_set() or self._timed_out():
            return extra_hosts
        if host.hostname.lower() in self._redirect_alias:
            return extra_hosts
        origin = origin_url(scheme, host.hostname, port)
        if not self._mark_url(origin + "/"):
            return extra_hosts
        base = self.http.probe(scheme, host.hostname, port, "/")
        if base.error and base.status is None:
            if base.error and "timeout" not in (base.error or ""):
                log.debug("service miss %s", base.url)
            elif base.error:
                self._error(f"timeout {base.url}")
            return extra_hosts
        if scheme == "https" and base.status is not None:
            with self._lock:
                self._https_ok.add(host.hostname)
        tls = None
        if scheme == "https":
            tls = self.certs.fetch(host.hostname, port)
            base.tls = tls
            if tls:
                fp = tls.fingerprint_sha256 or ""
                expand_san = True
                if fp:
                    with self._lock:
                        if fp in self._cert_seen:
                            expand_san = False
                        else:
                            self._cert_seen.add(fp)
                if expand_san:
                    for name in self.certs.collect_hostnames(tls, source="tls-san"):
                        rec = dns.add_host(name, source="tls-san", confidence=75)
                        if rec is not None:
                            extra_hosts.append(rec)
        self._store_service(base, tls)
        if self._is_wildcard_duplicate(base, host):
            return extra_hosts

        baseline_probe = self.http.get(urljoin(origin + "/", self.soft404.build_path().lstrip("/")))
        hop_host = canonical_host_redirect(base.url, base.location)
        hop_host_rand = canonical_host_redirect(baseline_probe.url, baseline_probe.location)
        if hop_host and hop_host == hop_host_rand:
            with self._lock:
                self._redirect_alias.add(host.hostname.lower())
            rec = dns.add_host(hop_host, source="redirect-canonical", confidence=88)
            if rec is not None:
                extra_hosts.append(rec)
            self.live.note(
                f"{host.hostname} 301 -> {hop_host} (ayni site; path taramasi {hop_host})"
            )
            return extra_hosts
        baseline = self.soft404.from_probe(baseline_probe)
        with self._lock:
            self._baselines[origin] = baseline

        html = self.html.analyze(base.body_text, base)
        extra_hosts.extend(self._hosts_from_html(html, base.url, dns))
        js = self.js.extract_from_scripts(html.scripts, html.inline_scripts, base.url)
        favicon_hash, favicon_hit, asset_paths = self._assets(base, html)
        extra_hosts.extend(self._paths_to_hosts(js.urls, dns, source="js-url"))

        discovered_paths = list(js.paths)
        endpoints = EndpointDiscovery(
            self.scope,
            max_candidates=max(8, self.config.js_max_candidates),
            max_depth=max(0, self.config.discovery_depth),
        )
        endpoints.from_html(html, base.url)
        endpoints.from_js(js)
        if self.config.js_discovery and self.config.discovery_depth >= 1:
            script_urls = endpoints.script_urls(html, base.url, limit=self.config.js_max_files)
            for script in self.http.get_many(script_urls) if script_urls else []:
                if script.error or not script.body_text:
                    continue
                extra_js = self.js.extract(script.body_text, base_url=base.url)
                endpoints.from_js(extra_js)
                discovered_paths.extend(extra_js.paths)
        html_extra = endpoints.candidates("html")
        js_extra = list(js.paths) + endpoints.candidates("javascript")
        extra_paths = list(html_extra)
        extra_paths.extend(endpoints.candidates())
        if self._wayback_paths:
            extra_paths.extend(self._wayback_paths)
        if self._want_robots(host):
            robots_url = urljoin(origin + "/", "robots.txt")
            sitemap_url = urljoin(origin + "/", "sitemap.xml")
            robots, sitemap = self.http.get_many([robots_url, sitemap_url])
            if not self.soft404.is_soft_404(robots, baseline) and not looks_like_404_title(robots.title):
                extra_paths.extend(self._parse_robots(robots, origin, dns, extra_hosts))
            if not self.soft404.is_soft_404(sitemap, baseline) and not looks_like_404_title(sitemap.title):
                extra_paths.extend(self._parse_sitemap(sitemap, dns, extra_hosts))

        cms = self.cms.detect(base, html=html, favicon_hash=favicon_hash, asset_paths=asset_paths)
        cms = self._merge_cms_from_headers(base, cms)
        path_list = self.paths.paths_for(
            cms,
            extra=extra_paths,
            html_paths=list(html.links) + list(html.scripts) + extra_paths,
            js_paths=js_extra,
            search_paths=self._search_paths,
            framework_detection=self.config.framework_detection,
        )

        self._consider_finding(
            base,
            html,
            cms,
            path="/",
            baseline=baseline,
            favicon_hit=favicon_hit,
            known_path=False,
        )

        workers = max(1, min(24, self.config.threads, max(8, self.config.host_concurrency * 2)))
        self.live.phase(f"path taramasi: {host.hostname} ({len(path_list)} path)")
        expandable = self._probe_path_list(
            origin,
            path_list,
            cms=cms,
            baseline=baseline,
            favicon_hash=favicon_hash,
            favicon_hit=favicon_hit,
            asset_paths=asset_paths,
            workers=workers,
        )
        if self.config.discovery_depth >= 1 and expandable:
            already = {smart_key(item) for item in path_list}
            smart = expand_from_bases(
                expandable,
                already=already,
                max_candidates=max(8, min(64, self.config.js_max_candidates)),
                max_depth=max(1, self.config.discovery_depth),
            )
            for child in smart:
                self.paths.remember(child, "smart_path")
            if smart:
                self.live.phase(f"smart-path: {host.hostname} ({len(smart)} aday)")
                self._probe_path_list(
                    origin,
                    smart,
                    cms=cms,
                    baseline=baseline,
                    favicon_hash=favicon_hash,
                    favicon_hit=favicon_hit,
                    asset_paths=asset_paths,
                    workers=workers,
                )
        return extra_hosts

    def _probe_path_list(
        self,
        origin: str,
        path_list: list[str],
        *,
        cms,
        baseline,
        favicon_hash,
        favicon_hit: bool,
        asset_paths: list[str],
        workers: int,
    ) -> list[str]:
        expandable: list[str] = []
        self.live.begin_http(len(path_list))
        idx = 0
        while idx < len(path_list):
            if self.stop.is_set() or self._timed_out():
                break
            chunk = path_list[idx : idx + workers]
            idx += workers
            planned: list[tuple[str, str]] = []
            for path in chunk:
                url = urljoin(origin + "/", path.lstrip("/"))
                if self.stop.is_set() or self._timed_out():
                    continue
                if not self.scope.url_in_scope(url):
                    host_name = hostname_from_url(url)
                    if host_name:
                        self.scope.check_host(host_name, "path", url=url)
                    continue
                if not self._mark_url(url):
                    continue
                planned.append((path, url))
            probes = self.http.get_many([item[1] for item in planned]) if planned else []
            for (path, _url), probe in zip(planned, probes):
                try:
                    landing = self._finish_path_probe(
                        probe,
                        path=path,
                        cms=cms,
                        baseline=baseline,
                        favicon_hash=favicon_hash,
                        favicon_hit=favicon_hit,
                        asset_paths=asset_paths,
                        discovery_source=self.paths.source_of(path),
                    )
                    if landing is not None and is_expandable_base(
                        path, status=landing.status, soft_404=bool(landing.soft_404)
                    ):
                        expandable.append(path)
                except Exception as extra_exc:
                    self._error(f"{origin} path: {extra_exc}")
        return expandable

    def _finish_path_probe(
        self,
        probe: ProbeResult,
        *,
        path: str,
        cms,
        baseline: Baseline,
        favicon_hash: Optional[str],
        favicon_hit: bool,
        asset_paths: list[str],
        discovery_source: str = "wordlist",
    ) -> ProbeResult | None:
        hops = [probe]
        if probe.error == "duplicate":
            return None
        if probe.status in (301, 302, 303, 307, 308) and probe.location:
            if canonical_host_redirect(probe.url, probe.location):
                return None
            nxt = self.redirects.next_url(probe.url, probe.location)
            if nxt and self.redirects.looks_admin([probe.url, nxt]):
                hops = follow_in_scope(self.http.get, probe, self.redirects, max_hops=1)
        landing = hops[-1] if hops else probe
        landing.redirect_chain = [h.url for h in hops]
        page_html = self.html.analyze(landing.body_text, landing)
        page_cms = self.cms.detect(
            landing,
            html=page_html,
            favicon_hash=favicon_hash,
            asset_paths=asset_paths + page_html.scripts + page_html.stylesheets,
        )
        if cms.name and not page_cms.name:
            page_cms = cms
        elif page_cms.name and cms.name and page_cms.confidence < cms.confidence:
            page_cms = cms
        is_soft = self.soft404.is_soft_404(landing, baseline)
        landing.soft_404 = is_soft
        if is_soft and landing.status not in (401, 403, 301, 302, 303, 307, 308):
            if not (page_html and page_html.has_password_form):
                return landing
        if landing.status in (301, 302, 303, 307, 308) and canonical_host_redirect(landing.url, landing.location):
            return None
        if self._duplicate_signature(landing):
            return landing
        admin_redirect = self.redirects.looks_admin(landing.redirect_chain or [landing.url])
        self._consider_finding(
            landing,
            page_html,
            page_cms,
            path=path,
            baseline=baseline,
            favicon_hit=favicon_hit,
            known_path=True,
            admin_redirect=admin_redirect,
            discovery_source=discovery_source,
        )
        return landing

    def _consider_finding(
        self,
        probe: ProbeResult,
        html: HTMLAnalysis,
        cms: CMSResult,
        *,
        path: str,
        baseline: Baseline,
        favicon_hit: bool,
        known_path: bool,
        admin_redirect: bool = False,
        discovery_source: str = "wordlist",
    ) -> None:
        if probe.status is None:
            return
        if looks_like_404_title(probe.title) and probe.status in (200, 201, 204):
            if not (html and html.has_password_form):
                return
        is_soft = probe.soft_404 or self.soft404.is_soft_404(probe, baseline)
        if not admin_redirect:
            admin_redirect = self.redirects.looks_admin(probe.redirect_chain or [])
        finding = self.correlate.classify(
            probe,
            html,
            cms,
            path=path,
            soft_404=is_soft,
            admin_redirect=admin_redirect,
            favicon_hit=favicon_hit,
            known_path=known_path,
        )
        if finding is None:
            return
        finding.discovery_source = discovery_source
        with self._lock:
            self._findings.append(finding)
        self.live.finding(finding)

    def _duplicate_signature(self, probe: ProbeResult) -> bool:
        if probe.signature is None:
            return False
        key = signature_key(probe.signature)
        canon = canonical_url(probe.url)
        with self._lock:
            existing = self._sig_index.get(key)
            if existing and existing != canon:
                if probe.status == 404 and not probe.location:
                    return True
            self._sig_index[key] = canon
        return False

    def _store_service(self, probe: ProbeResult, tls) -> None:
        rec = ServiceRecord(
            scheme=probe.scheme,
            host=probe.host,
            port=probe.port,
            status=probe.status,
            headers=probe.headers,
            server=probe.server,
            content_type=probe.content_type,
            content_length=probe.content_length,
            location=probe.location,
            title=probe.title,
            response_time=probe.response_time,
            tls=tls,
            url=probe.url,
            error=probe.error,
        )
        with self._lock:
            self._services.append(rec)

    def _assets(self, base: ProbeResult, html: HTMLAnalysis) -> tuple[Optional[str], bool, list[str]]:
        paths = list(html.scripts) + list(html.stylesheets) + list(html.links)
        icon_href = html.icon_href or "/favicon.ico"
        icon_url = icon_url_from(base.url, icon_href)
        host = hostname_from_url(icon_url)
        favicon_hash = None
        hit = False
        if self.config.favicon_fingerprint and host and self.scope.contains(host):
            try:
                digest, match = self.favicons.fetch(self.http, icon_url)
            except Exception:
                digest, match = None, None
            favicon_hash = digest
            if match is not None:
                hit = True
        asset_blob = " ".join(paths).lower()
        hints = (
            "wp-content",
            "wp-includes",
            "wp-admin",
            "/administrator/",
            "misc/drupal",
            "sites/all",
            "grafana",
            "kibana",
            "jenkins",
            "phpmyadmin",
            "cpanel",
            "plesk",
            "whm",
            "directadmin",
            "hestia",
        )
        if any(h in asset_blob for h in hints):
            hit = True
        if favicon_hash:
            for spec in self.cms.engine.defs.values():
                if not isinstance(spec, dict):
                    continue
                for pattern in spec.get("patterns") or []:
                    if (pattern.get("kind") or "").lower() == "favicon":
                        expected = (pattern.get("sha256") or pattern.get("value") or "").lower()
                        if expected and expected == favicon_hash.lower():
                            hit = True
        return favicon_hash, hit, paths

    def _hosts_from_html(self, html: HTMLAnalysis, base_url: str, dns: DNSDiscovery) -> list[HostRecord]:
        found: list[HostRecord] = []
        for raw in html.links + html.scripts + html.stylesheets:
            abs_url = urljoin(base_url, raw)
            parsed = urlparse(abs_url)
            if not parsed.hostname:
                continue
            rec = dns.add_host(parsed.hostname, source="html-link", confidence=40)
            if rec is not None:
                found.append(rec)
        return found

    def _paths_to_hosts(self, urls: list[str], dns: DNSDiscovery, source: str) -> list[HostRecord]:
        found: list[HostRecord] = []
        for url in urls:
            host = hostname_from_url(url)
            if not host:
                continue
            rec = dns.add_host(host, source=source, confidence=40)
            if rec is not None:
                found.append(rec)
        return found

    def _parse_robots(
        self,
        probe: ProbeResult,
        origin: str,
        dns: DNSDiscovery,
        extra_hosts: list[HostRecord],
    ) -> list[str]:
        paths: list[str] = []
        text = probe.body_text or ""
        for match in ROBOTS_PATH_RE.findall(text):
            value = match.strip()
            if value.lower().startswith("http"):
                host = hostname_from_url(value)
                if host:
                    rec = dns.add_host(host, source="robots", confidence=45)
                    if rec:
                        extra_hosts.append(rec)
                parsed = urlparse(value)
                if parsed.path:
                    paths.append(parsed.path)
            elif value.startswith("/"):
                paths.append(value.split()[0])
        return [p for p in paths if any(k in p.lower() for k in ("admin", "login", "dashboard", "manage", "panel", "wp-"))]

    def _parse_sitemap(
        self,
        probe: ProbeResult,
        dns: DNSDiscovery,
        extra_hosts: list[HostRecord],
    ) -> list[str]:
        paths: list[str] = []
        text = probe.body_text or ""
        for loc in SITEMAP_LOC_RE.findall(text)[:200]:
            url = loc.strip()
            host = hostname_from_url(url)
            if host:
                rec = dns.add_host(host, source="sitemap", confidence=45)
                if rec:
                    extra_hosts.append(rec)
            parsed = urlparse(url)
            path = parsed.path or "/"
            if any(k in path.lower() for k in ("admin", "login", "dashboard", "wp-")):
                paths.append(path)
        return paths

    def _merge_cms_from_headers(self, probe: ProbeResult, cms: CMSResult) -> CMSResult:
        server = (probe.server or "").lower()
        powered = header_get(probe.headers, "x-powered-by").lower()
        blob = f"{server} {powered} {header_get(probe.headers, 'set-cookie').lower()}"
        mapping = (
            ("cpanel", "cpanel"),
            ("whm", "cpanel"),
            ("plesk", "plesk"),
            ("directadmin", "directadmin"),
            ("webmin", "webmin"),
            ("jenkins", "jenkins"),
            ("grafana", "grafana"),
            ("kibana", "kibana"),
            ("gitlab", "gitlab"),
            ("wordpress", "wordpress"),
        )
        for token, name in mapping:
            if token in blob and not cms.name:
                cms.name = name
                cms.label = name
                cms.panel_type = name
                cms.admin_paths = list(self.paths.cms.engine.defs.get(name, {}).get("admin_paths") or [])
        return cms

    def _capture_wildcard_http(self, hostname: str) -> None:
        for scheme, port in (("http", 80), ("https", 443)):
            if not self.ports.is_open(hostname, port):
                continue
            probe = self.http.probe(scheme, hostname, port, "/")
            if probe.body_hash:
                self._wildcard_http_hash[scheme] = probe.body_hash

    def _is_wildcard_duplicate(self, probe: ProbeResult, host: HostRecord) -> bool:
        if not host.wildcard:
            return False
        expected = self._wildcard_http_hash.get(probe.scheme)
        if expected and probe.body_hash == expected:
            return True
        return False

    def _looks_like_wildcard_vhost(self, hostname: str) -> bool:
        # Dictionary hosts that resolved only because of wildcard AND share HTTP body
        # are skipped later; here we still scan them unless we already know the hash.
        return False

    def _error(self, message: str) -> None:
        log.warning(message)
        with self._lock:
            self._errors.append(f"{utc_now()} {message}")
