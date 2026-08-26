from __future__ import annotations

import hashlib
import logging
import os
import socket
import ssl
import tempfile
from typing import Optional

from .models import TLSMetadata
from .scope import ScopeEngine, normalize_hostname

log = logging.getLogger("adminfinder.tls")


class CertificateDiscovery:
    def __init__(self, scope: ScopeEngine, timeout: float = 8.0) -> None:
        self.scope = scope
        self.timeout = timeout

    def fetch(self, host: str, port: int = 443) -> Optional[TLSMetadata]:
        der: Optional[bytes] = None
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    der = ssock.getpeercert(binary_form=True)
        except OSError as exc:
            log.debug("TLS connect failed %s:%s %s", host, port, exc)
            return None
        if not der:
            return None
        parsed = _decode_cert(der)
        san = _extract_san(parsed)
        cn = _extract_cn(parsed)
        issuer = _extract_issuer(parsed)
        meta = TLSMetadata(
            cn=cn,
            san=san,
            issuer=issuer,
            not_before=parsed.get("notBefore"),
            not_after=parsed.get("notAfter"),
            fingerprint_sha256=hashlib.sha256(der).hexdigest(),
        )
        return meta

    def collect_hostnames(self, meta: TLSMetadata, source: str = "tls-san") -> list[str]:
        found: list[str] = []
        names = list(meta.san)
        if meta.cn:
            names.append(meta.cn)
        for raw in names:
            host = normalize_hostname(raw)
            if not host or host.startswith("*."):
                if host.startswith("*."):
                    # wildcard SAN: record apex candidate only if in scope
                    apex = host[2:]
                    if self.scope.check_host(apex, source):
                        found.append(apex)
                continue
            if self.scope.check_host(host, source):
                found.append(host)
        return found


def _decode_cert(der: bytes) -> dict:
    pem = ssl.DER_cert_to_PEM_cert(der)
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="utf-8") as handle:
            handle.write(pem)
            path = handle.name
        try:
            return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
        except Exception:
            return {}
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def _extract_cn(parsed: dict) -> Optional[str]:
    subject = parsed.get("subject") or ()
    for rdn in subject:
        for key, value in rdn:
            if str(key).lower() in {"commonname", "common name"}:
                return str(value)
    return None


def _extract_issuer(parsed: dict) -> Optional[str]:
    issuer = parsed.get("issuer") or ()
    parts: list[str] = []
    for rdn in issuer:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else None


def _extract_san(parsed: dict) -> list[str]:
    names: list[str] = []
    for item in parsed.get("subjectAltName") or ():
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            kind, value = item[0], item[1]
            if str(kind).upper() in {"DNS", "DNSNAME"}:
                names.append(str(value))
    return names
