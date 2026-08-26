from __future__ import annotations

import logging
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable

from .constants import HIGH_VALUE_PORTS

log = logging.getLogger("adminfinder.port")


class PortProbe:
    def __init__(self, timeout: float = 3.0, workers: int = 16) -> None:
        self.timeout = max(0.5, float(timeout))
        self.workers = max(1, int(workers))

    def is_open(self, host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, int(port)), timeout=self.timeout):
                return True
        except OSError:
            return False

    def probe(
        self,
        host: str,
        ports: Iterable[int] | None = None,
        stop_event=None,
    ) -> list[int]:
        wanted = list(ports or HIGH_VALUE_PORTS)
        open_ports: list[int] = []
        workers = min(self.workers, max(1, len(wanted)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(self.is_open, host, port): int(port) for port in wanted}
            for future in as_completed(futures):
                if stop_event is not None and stop_event.is_set():
                    break
                port = futures[future]
                try:
                    if future.result():
                        open_ports.append(port)
                except Exception as exc:
                    log.debug("port probe %s:%s %s", host, port, exc)
        return sorted(set(open_ports))

