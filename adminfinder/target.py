"""Reject numbers and non-domains before a scan starts."""

from __future__ import annotations

import ipaddress
from functools import lru_cache

from .scope import normalize_domain

_BLOCKED_TLD = frozenset({"local", "invalid", "localhost", "onion", "i2p"})


def looks_like_domain(value: str) -> tuple[str, str]:
    """Return (normalized_host, error). error is empty when the shape is a domain."""
    host = normalize_domain(value)
    if not host:
        return "", "ornekteki gibi yaz: example.com"
    if host.startswith("*."):
        host = host[2:]
    if host.startswith("www.") and host.count(".") >= 2:
        rest = host[4:]
        if "." in rest:
            host = rest
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip or host.replace(".", "").isdigit():
        return "", "bu bir site degil. ornekteki gibi yaz: example.com"
    if " " in host or "/" in host:
        return "", "ornekteki gibi yaz: example.com"
    labels = [part for part in host.split(".") if part]
    if len(labels) < 2:
        return "", "ornekteki gibi yaz: example.com"
    tld = labels[-1]
    if tld.startswith("xn--"):
        pass
    elif not tld.isalpha() or len(tld) < 2:
        return "", "ornekteki gibi yaz: example.com"
    if tld in _BLOCKED_TLD:
        return "", "ornekteki gibi yaz: example.com"
    for label in labels:
        if not label.replace("-", "").replace("_", "").isalnum():
            return "", "ornekteki gibi yaz: example.com"
        if label.isdigit() and label == labels[-1]:
            return "", "ornekteki gibi yaz: example.com"
    return host, ""


@lru_cache(maxsize=64)
def domain_resolves(host: str) -> bool:
    """True when the apex or www has A/AAAA. Cached per process."""
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return False
    try:
        import dns.exception
        import dns.resolver
    except Exception:
        return False
    resolver = dns.resolver.Resolver(configure=True)
    resolver.lifetime = 2.0
    resolver.timeout = 2.0
    names = (host, f"www.{host}")
    types = ("A", "AAAA")
    for name in names:
        for rdtype in types:
            try:
                answer = resolver.resolve(name, rdtype, lifetime=2.0)
                if answer:
                    return True
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
                continue
            except dns.exception.DNSException:
                continue
            except Exception:
                continue
    return False


def validate_target(value: str, *, resolve: bool = True) -> tuple[str, str]:
    """Return (domain, error). On success error is '' and domain is the apex host."""
    host, err = looks_like_domain(value)
    if err:
        return "", err
    if not resolve:
        return host, ""
    if not domain_resolves(host):
        return (
            "",
            f"'{host}' icin DNS kaydi yok. ornekteki gibi yaz: example.com",
        )
    return host, ""
