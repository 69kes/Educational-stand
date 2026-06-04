from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Dict


@dataclass
class StatsCollector:

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._total = 0
        self._blocked = 0
        self._proxied = 0

    def increment_total(self, n: int = 1) -> None:
        with self._lock:
            self._total += int(n)

    def increment_blocked(self, n: int = 1) -> None:
        with self._lock:
            self._blocked += int(n)

    def increment_proxied(self, n: int = 1) -> None:
        with self._lock:
            self._proxied += int(n)

    def snapshot(self) -> Dict[str, int]:
        """
        Return a consistent snapshot suitable for a web API response.
        """
        with self._lock:
            return {
                "total": self._total,
                "blocked": self._blocked,
                "proxied": self._proxied,
            }

    def reset(self) -> None:
        with self._lock:
            self._total = 0
            self._blocked = 0
            self._proxied = 0

