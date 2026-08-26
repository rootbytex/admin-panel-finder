from __future__ import annotations

import asyncio
import threading
import time


class RateLimiter:
    """Token-bucket limiter with cooperative backoff on 429/503."""

    def __init__(self, rate: float = 5.0) -> None:
        self._lock = threading.Lock()
        self._initial_rate = max(0.2, float(rate))
        self._rate = self._initial_rate
        self._tokens = self._rate
        self._updated = time.monotonic()
        self._backoff_until = 0.0
        self._min_rate = 0.4

    @property
    def rate(self) -> float:
        with self._lock:
            return self._rate

    def acquire(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                if now < self._backoff_until:
                    wait = self._backoff_until - now
                else:
                    elapsed = now - self._updated
                    self._tokens = min(self._rate, self._tokens + elapsed * self._rate)
                    self._updated = now
                    if self._tokens >= 1.0:
                        self._tokens -= 1.0
                        return
                    wait = (1.0 - self._tokens) / self._rate if self._rate else 0.2
            time.sleep(max(wait, 0.001))

    async def acquire_async(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                if now < self._backoff_until:
                    wait = self._backoff_until - now
                else:
                    elapsed = now - self._updated
                    self._tokens = min(self._rate, self._tokens + elapsed * self._rate)
                    self._updated = now
                    if self._tokens >= 1.0:
                        self._tokens -= 1.0
                        return
                    wait = (1.0 - self._tokens) / self._rate if self._rate else 0.2
            await asyncio.sleep(max(wait, 0.001))

    def backoff(self, seconds: float | None = None) -> None:
        with self._lock:
            self._rate = max(self._min_rate, self._rate * 0.5)
            delay = seconds if seconds is not None else min(4.0, 2.0 / max(self._rate, 0.1))
            self._backoff_until = max(self._backoff_until, time.monotonic() + delay)
            self._tokens = 0.0

    def reset(self) -> None:
        with self._lock:
            self._rate = self._initial_rate
            self._tokens = self._rate
            self._backoff_until = 0.0
            self._updated = time.monotonic()


class HostLimiter:
    def __init__(self, per_host: int = 2) -> None:
        self._per_host = max(1, int(per_host))
        self._guard = threading.Lock()
        self._semaphores: dict[str, threading.BoundedSemaphore] = {}

    def semaphore(self, host: str) -> threading.BoundedSemaphore:
        key = (host or "").lower()
        with self._guard:
            if key not in self._semaphores:
                self._semaphores[key] = threading.BoundedSemaphore(self._per_host)
            return self._semaphores[key]
