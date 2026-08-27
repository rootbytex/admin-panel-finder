from __future__ import annotations

import asyncio
import logging
import sys
import threading
import time
from concurrent.futures import TimeoutError as FutureTimeout
from typing import Any, Optional
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter

from .constants import USER_AGENT
from .models import ProbeResult, ResponseSignature
from .progress import LiveDisplay
from .rate_limit import HostLimiter, RateLimiter
from .util import (
    decode_body,
    extract_title,
    header_get,
    length_bucket,
    origin_url,
    scan_key,
    selected_headers,
    sha256_bytes,
)

log = logging.getLogger("adminfinder.http")

if sys.platform == "win32":
    try:
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    except Exception:
        pass

_CURL_HTTP = {1: "http/1.0", 2: "http/1.1", 3: "h2", 4: "h2", 30: "h3", 31: "h3"}


def available_http_clients() -> dict[str, bool]:
    found = {"requests": True, "curl_cffi": False, "httpx": False}
    try:
        import curl_cffi  # noqa: F401

        found["curl_cffi"] = True
    except Exception:
        pass
    try:
        import httpx  # noqa: F401

        found["httpx"] = True
    except Exception:
        pass
    return found


def resolve_http_client(name: str = "auto") -> str:
    wanted = (name or "auto").strip().lower()
    found = available_http_clients()
    if wanted in {"curl_cffi", "curl", "cffi"}:
        return "curl_cffi" if found["curl_cffi"] else _fallback_from("curl_cffi", found)
    if wanted == "httpx":
        return "httpx" if found["httpx"] else _fallback_from("httpx", found)
    if wanted == "requests":
        return "requests"
    if found["curl_cffi"]:
        return "curl_cffi"
    if found["httpx"]:
        return "httpx"
    return "requests"


def _fallback_from(missing: str, found: dict[str, bool]) -> str:
    log.warning("%s not available, falling back", missing)
    if missing != "curl_cffi" and found["curl_cffi"]:
        return "curl_cffi"
    if found["httpx"]:
        return "httpx"
    return "requests"


def _http_version_label(value: Any) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, str):
        lower = value.lower()
        if "3" in lower:
            return "h3"
        if "2" in lower:
            return "h2"
        if "1.1" in lower:
            return "http/1.1"
        return lower
    try:
        return _CURL_HTTP.get(int(value), str(value))
    except (TypeError, ValueError):
        return str(value)


class LoopThread:
    """Dedicated asyncio loop so thread workers can await curl_cffi/httpx."""

    def __init__(self) -> None:
        try:
            self.loop = asyncio.new_event_loop()
        except Exception:
            if sys.platform == "win32":
                self.loop = asyncio.SelectorEventLoop()
            else:
                raise
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._main, name="aegis-http-loop", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("HTTP event loop failed to start")

    def _main(self) -> None:
        asyncio.set_event_loop(self.loop)
        self._ready.set()
        self.loop.run_forever()

    def run(self, coro, timeout: float | None = None):
        if not self.loop.is_running():
            raise RuntimeError("HTTP event loop is stopped")
        future = asyncio.run_coroutine_threadsafe(coro, self.loop)
        try:
            return future.result(timeout)
        except FutureTimeout:
            future.cancel()
            raise

    def stop(self) -> None:
        if self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=3)
        try:
            self.loop.close()
        except Exception:
            pass


class HTTPProbe:
    def __init__(
        self,
        rate_limiter: RateLimiter,
        host_limiter: HostLimiter,
        timeout: float = 8.0,
        max_retries: int = 2,
        max_body: int = 30 * 1024,
        stop_event=None,
        user_agent: str = USER_AGENT,
        live: LiveDisplay | None = None,
        proxy: str | None = None,
        connect_timeout: float = 1.5,
        http_client: str = "auto",
        http3: bool = True,
        impersonate: str = "chrome",
    ) -> None:
        self.rate_limiter = rate_limiter
        self.host_limiter = host_limiter
        self.timeout = timeout
        self.connect_timeout = min(connect_timeout, timeout)
        self.max_retries = max_retries
        self.max_body = max_body
        self.stop_event = stop_event
        self.live = live
        self.proxy = (proxy or "").strip() or None
        self.user_agent = user_agent
        self.http3 = bool(http3)
        self.impersonate = (impersonate or "").strip()
        self.backend = resolve_http_client(http_client)
        self._host_limit = max(1, int(getattr(host_limiter, "_per_host", 8) or 8))
        self._loop: LoopThread | None = None
        self._curl = None
        self._httpx = None
        self._async_host_sems: dict[str, asyncio.Semaphore] = {}
        self._h3_state: dict[str, str] = {}
        self._curl_http_versions: tuple[Any, Any] | None = None
        self._gate = threading.Lock()
        self._url_keys: set[str] = set()
        self._result_cache: dict[str, ProbeResult] = {}
        self.session = requests.Session()
        adapter = HTTPAdapter(pool_connections=64, pool_maxsize=64, max_retries=0, pool_block=False)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self.session.headers.update(
            {
                "User-Agent": user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.8",
                "Connection": "keep-alive",
            }
        )
        self.session.max_redirects = 0
        if self.proxy:
            self.session.proxies.update({"http": self.proxy, "https": self.proxy})
        try:
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass
        if self.backend in {"curl_cffi", "httpx"}:
            try:
                self._loop = LoopThread()
            except Exception as exc:
                log.warning("asyncio loop failed (%s), using requests", exc)
                self.backend = "requests"
                self._loop = None
        log.debug("HTTP client: %s", self.describe())

    def describe(self) -> str:
        parts = [self.backend]
        if self.backend == "curl_cffi":
            parts.append("HTTP/2")
            if self.http3:
                parts.append("HTTP/3-try")
            if self.impersonate:
                parts.append(f"impersonate={self.impersonate}")
        elif self.backend == "httpx":
            parts.append("HTTP/2")
            if self.http3:
                parts.append("no-HTTP/3")
        else:
            parts.append("HTTP/1.1")
        return " ".join(parts)

    def close(self) -> None:
        if self._loop is not None:
            try:
                self._loop.run(self._aclose(), timeout=4)
            except Exception:
                pass
            self._loop.stop()
            self._loop = None
        try:
            self.session.close()
        except Exception:
            pass

    async def _aclose(self) -> None:
        if self._curl is not None:
            try:
                await self._curl.close()
            except Exception:
                pass
            self._curl = None
        if self._httpx is not None:
            try:
                await self._httpx.aclose()
            except Exception:
                pass
            self._httpx = None

    def probe(self, scheme: str, host: str, port: int, path: str = "/") -> ProbeResult:
        url = origin_url(scheme, host, port)
        if path and path != "/":
            url = url.rstrip("/") + path
        return self.get(url, host=host)

    def get(self, url: str, host: str | None = None) -> ProbeResult:
        return self._dispatch("GET", url, host)

    def head(self, url: str) -> ProbeResult:
        parsed = urlparse(url)
        return self._dispatch("HEAD", url, parsed.hostname or "")

    def _dup_result(self, url: str, host: str = "") -> ProbeResult:
        parsed_host = host or urlparse(url).hostname or ""
        result = self._blank("GET", url, parsed_host)
        result.error = "duplicate"
        return result

    def _claim(self, url: str) -> Optional[ProbeResult]:
        key = scan_key(url)
        with self._gate:
            cached = self._result_cache.get(key)
            if cached is not None:
                return cached
            if key in self._url_keys:
                return self._dup_result(url)
            self._url_keys.add(key)
            return None

    def _remember(self, url: str, result: ProbeResult) -> None:
        if result.error in {"duplicate", "cancelled"}:
            return
        with self._gate:
            self._result_cache[scan_key(url)] = result
            other = scan_key(result.url)
            self._result_cache[other] = result
            self._url_keys.add(other)

    def get_many(self, urls: list[str]) -> list[ProbeResult]:
        if not urls:
            return []
        ordered: list[Optional[ProbeResult]] = [None] * len(urls)
        pending_idx: list[int] = []
        pending_urls: list[str] = []
        for idx, url in enumerate(urls):
            hit = self._claim(url)
            if hit is not None:
                ordered[idx] = hit
            else:
                pending_idx.append(idx)
                pending_urls.append(url)
        if not pending_urls:
            return [item if item is not None else self._dup_result(urls[i]) for i, item in enumerate(ordered)]
        fetched: list[ProbeResult]
        if self.backend == "requests" or self._loop is None:
            if len(pending_urls) == 1:
                fetched = [self._sync_call("GET", pending_urls[0], urlparse(pending_urls[0]).hostname or "")]
            else:
                from concurrent.futures import ThreadPoolExecutor

                workers = max(1, min(self._host_limit, len(pending_urls)))
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    fetched = list(
                        pool.map(
                            lambda u: self._sync_call("GET", u, urlparse(u).hostname or ""),
                            pending_urls,
                        )
                    )
        else:
            timeout = (self.timeout + self.connect_timeout + 1.5) * max(1, self.max_retries) + 8
            try:
                fetched = self._loop.run(self._aget_many(pending_urls), timeout=timeout)
            except FutureTimeout:
                fetched = [
                    ProbeResult(
                        scheme=u.split("://", 1)[0] if "://" in u else "http",
                        host=urlparse(u).hostname or "",
                        port=_port_of(u),
                        url=u,
                        error="timeout:batch",
                    )
                    for u in pending_urls
                ]
        for idx, url, probe in zip(pending_idx, pending_urls, fetched):
            self._remember(url, probe)
            ordered[idx] = probe
        return [item if item is not None else self._dup_result(urls[i]) for i, item in enumerate(ordered)]

    def _dispatch(self, method: str, url: str, host: str | None) -> ProbeResult:
        parsed_host = host or urlparse(url).hostname or ""
        hit = self._claim(url)
        if hit is not None:
            return hit
        if self.backend == "requests" or self._loop is None:
            result = self._sync_call(method, url, parsed_host)
            self._remember(url, result)
            return result
        timeout = (self.timeout + self.connect_timeout + 1.0) * max(1, self.max_retries) + 4
        try:
            result = self._loop.run(self._aget(method, url, parsed_host), timeout=timeout)
        except FutureTimeout:
            result = self._blank(method, url, parsed_host)
            result.error = "timeout:loop"
            if self.live is not None:
                self.live.http(result, method=method)
        except Exception as exc:
            log.debug("async http failed, sync fallback: %s", exc)
            result = self._sync_call(method, url, parsed_host)
        self._remember(url, result)
        return result

    def _blank(self, method: str, url: str, host: str) -> ProbeResult:
        return ProbeResult(
            scheme=url.split("://", 1)[0] if "://" in url else "http",
            host=host,
            port=_port_of(url),
            url=url,
        )

    def _sync_call(self, method: str, url: str, host: str) -> ProbeResult:
        result = self._blank(method, url, host)
        if self.stop_event is not None and self.stop_event.is_set():
            result.error = "cancelled"
            return result
        sem = self.host_limiter.semaphore(host)
        acquired = sem.acquire(timeout=max(1.0, self.timeout + self.connect_timeout + 2.0))
        if not acquired:
            result.error = "timeout:host-busy"
            return result
        try:
            raw = self._request(method, url)
        finally:
            sem.release()
        return self._finish(result, raw, method)

    async def _aget_many(self, urls: list[str]) -> list[ProbeResult]:
        tasks = [self._aget("GET", url, urlparse(url).hostname or "") for url in urls]
        return list(await asyncio.gather(*tasks))

    async def _aget(self, method: str, url: str, host: str) -> ProbeResult:
        result = self._blank(method, url, host)
        if self.stop_event is not None and self.stop_event.is_set():
            result.error = "cancelled"
            return result
        await self.rate_limiter.acquire_async()
        sem = self._async_sem(host)
        async with sem:
            raw = await self._async_request(method, url, host)
        return self._finish(result, raw, method)

    def _async_sem(self, host: str) -> asyncio.Semaphore:
        key = (host or "").lower()
        sem = self._async_host_sems.get(key)
        if sem is None:
            sem = asyncio.Semaphore(self._host_limit)
            self._async_host_sems[key] = sem
        return sem

    def _finish(self, result: ProbeResult, raw: Optional[dict], method: str) -> ProbeResult:
        if raw is None:
            if not result.error:
                result.error = "no_response"
            if self.live is not None:
                self.live.http(result, method=method)
            return result
        result.status = raw.get("status")
        result.headers = raw.get("headers") or {}
        result.server = header_get(result.headers, "server")
        result.content_type = header_get(result.headers, "content-type")
        cl = header_get(result.headers, "content-length")
        result.content_length = int(cl) if cl.isdigit() else len(raw.get("body") or b"")
        result.location = header_get(result.headers, "location") or None
        result.body = raw.get("body") or b""
        ctype = (result.content_type or "").lower()
        if method != "HEAD" and ((not ctype) or any(x in ctype for x in ("html", "json", "xml", "text", "javascript"))):
            result.body_text = decode_body(result.body, result.content_type)
            result.title = extract_title(result.body_text)
        else:
            result.body_text = ""
            result.title = ""
        result.response_time = float(raw.get("elapsed") or 0.0)
        result.body_hash = sha256_bytes(result.body)
        result.error = raw.get("error")
        result.http_version = raw.get("http_version") or ""
        result.signature = make_signature(result)
        if self.live is not None:
            self.live.http(result, method=method)
        return result

    async def _async_request(self, method: str, url: str, host: str) -> dict:
        attempts = self.max_retries + 1
        last_error = None
        for attempt in range(attempts):
            if self.stop_event is not None and self.stop_event.is_set():
                return {"error": "cancelled", "status": None, "headers": {}, "body": b"", "elapsed": 0.0}
            started = time.monotonic()
            try:
                if self.backend == "curl_cffi":
                    payload = await self._curl_request(method, url, host)
                else:
                    payload = await self._httpx_request(method, url)
                payload["elapsed"] = payload.get("elapsed") or (time.monotonic() - started)
                status = payload.get("status")
                if status in (429, 503):
                    log.info("%s %s -> %s, backing off", method, url, status)
                    self.rate_limiter.backoff(seconds=min(2**attempt, 8))
                    last_error = f"http_{status}"
                    payload["error"] = last_error
                    if attempt + 1 < attempts:
                        await asyncio.sleep(min(2**attempt, 4))
                        await self.rate_limiter.acquire_async()
                        continue
                return payload
            except Exception as exc:
                last_error = _exc_to_error(exc)
                log.debug("async request error %s %s %s", method, url, exc)
                if "timeout" in last_error:
                    return {
                        "status": None,
                        "headers": {},
                        "body": b"",
                        "elapsed": time.monotonic() - started,
                        "error": last_error,
                    }
                if attempt + 1 < attempts:
                    await asyncio.sleep(0.2 * (attempt + 1))
                    await self.rate_limiter.acquire_async()
                    continue
                return {
                    "status": None,
                    "headers": {},
                    "body": b"",
                    "elapsed": time.monotonic() - started,
                    "error": last_error,
                }
        return {
            "status": None,
            "headers": {},
            "body": b"",
            "elapsed": 0.0,
            "error": last_error or "exhausted",
        }

    async def _ensure_curl(self):
        if self._curl is not None:
            return self._curl
        from curl_cffi.requests import AsyncSession

        kwargs: dict[str, Any] = {
            "timeout": (self.connect_timeout, self.timeout),
            "verify": False,
            "allow_redirects": False,
            "max_clients": 128,
        }
        if self.impersonate:
            kwargs["impersonate"] = self.impersonate
        else:
            kwargs["headers"] = dict(self.session.headers)
        if self.proxy:
            kwargs["proxy"] = self.proxy
        if not self.http3:
            try:
                from curl_cffi import CurlHttpVersion

                kwargs["http_version"] = CurlHttpVersion.V2TLS
            except Exception:
                pass
        try:
            self._curl = AsyncSession(loop=asyncio.get_running_loop(), **kwargs)
        except TypeError:
            kwargs.pop("max_clients", None)
            self._curl = AsyncSession(loop=asyncio.get_running_loop(), **kwargs)
        return self._curl

    def _curl_versions(self) -> tuple[Any, Any]:
        if self._curl_http_versions is None:
            try:
                from curl_cffi import CurlHttpVersion

                self._curl_http_versions = (CurlHttpVersion.V3, CurlHttpVersion.V2TLS)
            except Exception:
                self._curl_http_versions = ("v3", "v2tls")
        return self._curl_http_versions

    async def _curl_request(self, method: str, url: str, host: str) -> dict:
        session = await self._ensure_curl()
        v3, v2 = self._curl_versions()
        extra: dict[str, Any] = {}
        key = (host or "").lower()
        if self.http3 and self._h3_state.get(key) != "h2":
            extra["http_version"] = v3
        try:
            resp = await session.request(
                method,
                url,
                timeout=(self.connect_timeout, self.timeout),
                allow_redirects=False,
                verify=False,
                **extra,
            )
        except Exception:
            if self.http3 and extra and self._h3_state.get(key) != "h2":
                self._h3_state[key] = "h2"
                resp = await session.request(
                    method,
                    url,
                    timeout=(self.connect_timeout, self.timeout),
                    allow_redirects=False,
                    verify=False,
                    http_version=v2,
                )
            else:
                raise
        version = _http_version_label(getattr(resp, "http_version", None))
        if self.http3 and version == "h3":
            self._h3_state[key] = "h3"
        elif self.http3 and version:
            self._h3_state[key] = "h2"
        body = b"" if method == "HEAD" else (resp.content or b"")[: self.max_body]
        elapsed = 0.0
        if getattr(resp, "elapsed", None) is not None:
            try:
                elapsed = float(resp.elapsed.total_seconds())
            except Exception:
                elapsed = 0.0
        return {
            "status": int(resp.status_code),
            "headers": {str(k): str(v) for k, v in (resp.headers or {}).items()},
            "body": body,
            "elapsed": elapsed,
            "error": None,
            "http_version": version,
        }

    async def _ensure_httpx(self):
        if self._httpx is not None:
            return self._httpx
        import httpx

        timeout = httpx.Timeout(self.timeout, connect=self.connect_timeout)
        limits = httpx.Limits(max_connections=64, max_keepalive_connections=32)
        kwargs: dict[str, Any] = {
            "http2": True,
            "verify": False,
            "follow_redirects": False,
            "timeout": timeout,
            "limits": limits,
            "headers": dict(self.session.headers),
        }
        if self.proxy:
            kwargs["proxy"] = self.proxy
        self._httpx = httpx.AsyncClient(**kwargs)
        return self._httpx

    async def _httpx_request(self, method: str, url: str) -> dict:
        client = await self._ensure_httpx()
        if method == "HEAD":
            resp = await client.request(method, url)
            headers = {str(k): str(v) for k, v in resp.headers.items()}
            try:
                http_ver = str(resp.http_version)
            except Exception:
                http_ver = "h2"
            return {
                "status": int(resp.status_code),
                "headers": headers,
                "body": b"",
                "elapsed": float(resp.elapsed.total_seconds()) if resp.elapsed else 0.0,
                "error": None,
                "http_version": _http_version_label(http_ver) or "h2",
            }
        async with client.stream(method, url) as resp:
            chunks: list[bytes] = []
            size = 0
            async for chunk in resp.aiter_bytes():
                if not chunk:
                    continue
                chunks.append(chunk)
                size += len(chunk)
                if size >= self.max_body:
                    break
            body = b"".join(chunks)[: self.max_body]
            headers = {str(k): str(v) for k, v in resp.headers.items()}
            try:
                http_ver = str(resp.http_version)
            except Exception:
                http_ver = "h2"
            return {
                "status": int(resp.status_code),
                "headers": headers,
                "body": body,
                "elapsed": float(resp.elapsed.total_seconds()) if resp.elapsed else 0.0,
                "error": None,
                "http_version": _http_version_label(http_ver) or "h2",
            }

    def _request(self, method: str, url: str) -> Optional[dict]:
        attempts = self.max_retries + 1
        last_error = None
        for attempt in range(attempts):
            if self.stop_event is not None and self.stop_event.is_set():
                return {"error": "cancelled", "status": None, "headers": {}, "body": b"", "elapsed": 0.0}
            self.rate_limiter.acquire()
            started = time.monotonic()
            try:
                with self.session.request(
                    method,
                    url,
                    timeout=(self.connect_timeout, self.timeout),
                    allow_redirects=False,
                    stream=True,
                    verify=False,
                ) as resp:
                    elapsed = time.monotonic() - started
                    headers = {str(k): str(v) for k, v in resp.headers.items()}
                    if resp.status_code in (429, 503):
                        log.info("%s %s -> %s, backing off", method, url, resp.status_code)
                        self.rate_limiter.backoff(seconds=min(2**attempt, 8))
                        last_error = f"http_{resp.status_code}"
                        if attempt + 1 < attempts:
                            time.sleep(min(2**attempt, 8))
                            continue
                        body = _read_limited(resp, self.max_body) if method != "HEAD" else b""
                        return {
                            "status": resp.status_code,
                            "headers": headers,
                            "body": body,
                            "elapsed": elapsed,
                            "error": last_error,
                            "http_version": "http/1.1",
                        }
                    body = _read_limited(resp, self.max_body) if method != "HEAD" else b""
                    return {
                        "status": resp.status_code,
                        "headers": headers,
                        "body": body,
                        "elapsed": elapsed,
                        "error": None,
                        "http_version": "http/1.1",
                    }
            except requests.Timeout as exc:
                last_error = f"timeout:{exc}"
                log.debug("timeout %s %s", method, url)
                return {
                    "status": None,
                    "headers": {},
                    "body": b"",
                    "elapsed": time.monotonic() - started,
                    "error": last_error,
                }
            except requests.RequestException as exc:
                last_error = f"request:{exc.__class__.__name__}"
                log.debug("request error %s %s %s", method, url, exc)
                if attempt + 1 < attempts:
                    time.sleep(0.2 * (attempt + 1))
                    continue
                return {
                    "status": None,
                    "headers": {},
                    "body": b"",
                    "elapsed": time.monotonic() - started,
                    "error": last_error,
                }
        return {
            "status": None,
            "headers": {},
            "body": b"",
            "elapsed": 0.0,
            "error": last_error or "exhausted",
        }


def _exc_to_error(exc: BaseException) -> str:
    name = type(exc).__name__.lower()
    text = str(exc).lower()
    if "timeout" in name or "timeout" in text or "timed out" in text:
        return f"timeout:{exc}"
    return f"request:{type(exc).__name__}"


def _read_limited(resp: requests.Response, max_body: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    try:
        for chunk in resp.iter_content(chunk_size=4096):
            if not chunk:
                continue
            chunks.append(chunk)
            size += len(chunk)
            if size >= max_body:
                break
    except requests.RequestException:
        pass
    return b"".join(chunks)[:max_body]


def _port_of(url: str) -> int:
    from .util import port_from_url

    return port_from_url(url)


def make_signature(probe: ProbeResult) -> ResponseSignature:
    return ResponseSignature(
        status=probe.status,
        length_bucket=length_bucket(len(probe.body) if probe.body else (probe.content_length or 0)),
        title=(probe.title or "").strip().lower(),
        content_type=(probe.content_type or "").split(";")[0].strip().lower(),
        selected_headers=selected_headers(probe.headers),
        body_hash=probe.body_hash,
    )


def signature_key(sig: ResponseSignature) -> str:
    return "|".join(
        [
            str(sig.status),
            str(sig.length_bucket),
            sig.title,
            sig.content_type,
            sig.body_hash[:16],
        ]
    )
