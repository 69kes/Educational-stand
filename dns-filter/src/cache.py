from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


CacheKey = Tuple[str, str]  # (domain, qtype)


@dataclass(frozen=True)
class CacheEntry:
    response: bytes
    expires_at: float

    def is_expired(self, now: float) -> bool:
        return now >= self.expires_at


class DNSCache:

    def __init__(
        self,
        *,
        default_ttl_s: int = 300,
        cleanup_interval_s: int = 60,
        background_cleanup: bool = False,
    ) -> None:
        self.default_ttl_s = int(default_ttl_s)
        self.cleanup_interval_s = int(cleanup_interval_s)
        self._lock = threading.Lock()
        self._store: Dict[CacheKey, CacheEntry] = {}
        self._last_cleanup = 0.0

        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        if background_cleanup:
            self._thread = threading.Thread(target=self._cleanup_loop, name="dns-cache-cleaner", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        if self._thread is None:
            return
        self._stop.set()
        self._thread.join(timeout=2)

    def get(self, domain: str, qtype: str) -> Optional[bytes]:
        now = time.time()
        self._maybe_cleanup(now)
        key = (domain.lower().rstrip("."), qtype.upper())
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            if entry.is_expired(now):
                self._store.pop(key, None)
                return None
            return entry.response

    def put(self, domain: str, qtype: str, response: bytes, ttl: Optional[int] = None) -> None:
        now = time.time()
        self._maybe_cleanup(now)
        key = (domain.lower().rstrip("."), qtype.upper())
        ttl_s = self.default_ttl_s if ttl is None else max(0, int(ttl))
        expires_at = now + ttl_s
        with self._lock:
            self._store[key] = CacheEntry(response=response, expires_at=expires_at)

    def _maybe_cleanup(self, now: float) -> None:
        if (now - self._last_cleanup) < self.cleanup_interval_s:
            return
        self.cleanup(now)

    def cleanup(self, now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            expired = [k for k, v in self._store.items() if v.is_expired(now)]
            for k in expired:
                self._store.pop(k, None)
        self._last_cleanup = now

    def _cleanup_loop(self) -> None:
        while not self._stop.is_set():
            self.cleanup()
            self._stop.wait(self.cleanup_interval_s)

