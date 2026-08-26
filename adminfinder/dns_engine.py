from __future__ import annotations

import logging
import random
import string
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout, as_completed
from typing import Callable, Optional

from .models import HostRecord, utc_now
from .scope import ScopeEngine, normalize_hostname
from .wordlists import load_subdomain_wordlist

log = logging.getLogger("adminfinder.dns")

# Termux / some Android images have no /etc/resolv.conf.
_FALLBACK_NAMESERVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


def make_resolver(*, lifetime: float = 2.0, use_cache: bool = False):
    """Build a dnspython resolver. Falls back to public DNS when resolv.conf is missing."""
    import dns.resolver

    resolver = None
    try:
        resolver = dns.resolver.Resolver(configure=True)
        if not list(getattr(resolver, "nameservers", None) or []):
            resolver = None
    except Exception:
        resolver = None
    if resolver is None:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = list(_FALLBACK_NAMESERVERS)
    resolver.lifetime = lifetime
    resolver.timeout = min(lifetime, 2.0)
    if use_cache:
        try:
            resolver.cache = dns.resolver.Cache()
        except Exception:
            pass
    return resolver


def _random_label(prefix: str = "__aegis_") -> str:
    suffix = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(12))
    return f"{prefix}{suffix}"


class DNSDiscovery:
    def __init__(
        self,
        scope: ScopeEngine,
        timeout: float = 8.0,
        threads: int = 10,
    ) -> None:
        self.scope = scope
        self.timeout = timeout
        self.threads = max(1, threads)
        self.wildcard_detected = False
        self.wildcard_ips: set[str] = set()
        self.wildcard_probe_host: str | None = None
        self.axfr_success = False
        self.hosts: dict[str, HostRecord] = {}
        self.on_host = None
        self.on_progress: Callable[[str], None] | None = None
        self.on_tick: Callable[[str], None] | None = None
        self._qcache: dict[tuple[str, str], list[str]] = {}
        self._qlock = threading.Lock()
        self._local = threading.local()
        self._lifetime = min(max(0.8, float(timeout)), 1.8)

    def _progress(self, message: str) -> None:
        if self.on_progress:
            try:
                self.on_progress(message)
            except Exception:
                pass

    def _tick(self, message: str) -> None:
        if self.on_tick:
            try:
                self.on_tick(message)
            except Exception:
                pass

    def _get_resolver(self):
        resolver = getattr(self._local, "resolver", None)
        if resolver is not None:
            return resolver
        resolver = make_resolver(lifetime=self._lifetime, use_cache=True)
        self._local.resolver = resolver
        return resolver

    def add_host(
        self,
        hostname: str,
        source: str,
        confidence: float = 60.0,
        ips: Optional[list[str]] = None,
        record_type: Optional[str] = None,
        values: Optional[list[str]] = None,
        wildcard: bool = False,
    ) -> Optional[HostRecord]:
        host = normalize_hostname(hostname)
        if not host or host.startswith("*"):
            return None
        if not self.scope.check_host(host, source):
            return None
        existing = self.hosts.get(host)
        now = utc_now()
        if existing is None:
            record = HostRecord(
                hostname=host,
                source=source,
                confidence=confidence,
                first_seen=now,
                last_seen=now,
                ips=list(ips or []),
                sources=[source],
                wildcard=wildcard,
            )
            if record_type and values:
                record.records[record_type] = list(values)
            self.hosts[host] = record
            if self.on_host:
                try:
                    self.on_host(record)
                except Exception:
                    pass
            return record
        existing.touch(source, now)
        existing.confidence = max(existing.confidence, confidence)
        if wildcard:
            existing.wildcard = True
        for ip in ips or []:
            if ip not in existing.ips:
                existing.ips.append(ip)
        if record_type and values:
            bucket = existing.records.setdefault(record_type, [])
            for value in values:
                if value not in bucket:
                    bucket.append(value)
        return existing

    def _query(self, name: str, rdtype: str) -> list[str]:
        import dns.exception
        import dns.resolver

        key = (name.lower(), rdtype.upper())
        with self._qlock:
            cached = self._qcache.get(key)
        if cached is not None:
            return list(cached)
        values: list[str] = []
        try:
            answer = self._get_resolver().resolve(name, rdtype, lifetime=self._lifetime)
            for item in answer:
                text = str(item).rstrip(".")
                if text and text not in values:
                    values.append(text)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            values = []
        except dns.exception.DNSException as extra:
            log.debug("DNS %s %s failed: %s", rdtype, name, extra)
            values = []
        with self._qlock:
            self._qcache[key] = list(values)
        return values

    def detect_wildcard(self, root: str) -> None:
        self._progress("DNS wildcard kontrolu")
        label = _random_label()
        probe = f"{label}.{root}"
        ips = self._query(probe, "A")
        if ips:
            self.wildcard_detected = True
            self.wildcard_ips.update(ips)
            self.wildcard_probe_host = probe
            log.info("Wildcard DNS detected on %s via %s -> %s", root, probe, ", ".join(ips))

    def collect_root_records(self, root: str) -> None:
        self._progress(f"DNS kok kayitlari: {root}")
        for rdtype in ("A", "AAAA", "NS", "MX"):
            values = self._query(root, rdtype)
            if not values:
                continue
            ips = [v for v in values if rdtype in ("A", "AAAA")]
            self.add_host(
                root,
                source=f"dns-{rdtype.lower()}",
                ips=ips,
                record_type=rdtype,
                values=values,
                confidence=80,
            )
            if rdtype == "MX":
                for value in values:
                    host = value.split()[-1].rstrip(".")
                    self.add_host(host, source="dns-mx", confidence=55)
            if rdtype == "NS":
                for value in values:
                    self.add_host(value, source="dns-ns", confidence=55)

    def enumerate_wordlist(self, root: str) -> None:
        names = load_subdomain_wordlist()
        total = len(names)
        workers = min(self.threads, 48)
        self._progress(f"Alt alan adi taramasi: {total} etiket")
        done = 0
        lock = threading.Lock()
        started = time.monotonic()

        def resolve_one(label: str) -> None:
            if label.lower() in {"www", "@", "*"}:
                return
            fqdn = f"{label}.{root}"
            ips = self._query(fqdn, "A")
            if not ips:
                return
            wildcard = bool(self.wildcard_detected and set(ips).issubset(self.wildcard_ips))
            self.add_host(
                fqdn,
                source="wordlist",
                ips=ips,
                record_type="A",
                values=ips,
                wildcard=wildcard,
                confidence=35 if wildcard else 70,
            )

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(resolve_one, label): label for label in names}
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as extra:
                    log.debug("wordlist resolve error: %s", extra)
                with lock:
                    done += 1
                    current = done
                elapsed = max(0.05, time.monotonic() - started)
                self._tick(
                    f"DNS calisiyor  {current}/{total}  host:{len(self.hosts)}  "
                    f"{current / elapsed:.0f} etiket/sn"
                )
        self._progress(f"Alt alan adi taramasi bitti: {len(self.hosts)} kapsam ici host")

    def attempt_axfr(self, root: str) -> None:
        import dns.query
        import dns.zone

        ns_names = self._query(root, "NS")[:4]
        if not ns_names:
            return
        for ns_name in ns_names:
            ns_ips = self._query(ns_name, "A")[:2]
            for ns_ip in ns_ips:
                try:
                    zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, root, lifetime=1.2))
                except TypeError:
                    try:
                        zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, root, timeout=1.0))
                    except Exception as extra:
                        log.debug("AXFR %s @ %s failed: %s", root, ns_ip, extra)
                        continue
                except Exception as extra:
                    log.debug("AXFR %s @ %s failed: %s", root, ns_ip, extra)
                    continue
                self.axfr_success = True
                log.info("AXFR succeeded against %s (%s)", ns_name, ns_ip)
                for name in zone.nodes.keys():
                    fqdn = str(name.derelativize(zone.origin)).rstrip(".")
                    self.add_host(fqdn, source="axfr", confidence=90)
                return

    def discover(self, root: str) -> dict[str, HostRecord]:
        root = normalize_hostname(root)
        self.add_host(root, source="root", confidence=100)
        www = f"www.{root}"
        if www != root:
            ips = self._query(www, "A") or self._query(www, "AAAA")
            if ips:
                self.add_host(
                    www,
                    source="dns-www",
                    ips=ips,
                    record_type="A",
                    values=ips,
                    confidence=90,
                )
        self.detect_wildcard(root)
        self.collect_root_records(root)
        with ThreadPoolExecutor(max_workers=2) as pool:
            axfr_future = pool.submit(self.attempt_axfr, root)
            self.enumerate_wordlist(root)
            try:
                axfr_future.result(timeout=2.0)
            except FutureTimeout:
                axfr_future.cancel()
                self._progress("AXFR atlandi (timeout)")
            except Exception as extra:
                log.debug("AXFR task error: %s", extra)
        self._progress(f"DNS bitti: {len(self.hosts)} kapsam ici host")
        return self.hosts
