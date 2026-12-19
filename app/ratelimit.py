"""Per-IP scan rate limit: 10 scans per minute, in memory (specs.md 7, NFR Performance).

The client IP is `request.client.host`. Behind Caddy, uvicorn rewrites it from
X-Forwarded-For when started with proxy headers trusted (FORWARDED_ALLOW_IPS=*),
so two phones get separate limits instead of sharing Caddy's container IP.
Only safe because the app port is not published: clients reach it through Caddy alone.

State is per process and resets on restart: fine for one uvicorn worker.
"""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable

# Every POST under this prefix starts a scan (file, url, text), so all of them count.
SCAN_PATH_PREFIX = "/api/scan/"

WINDOW_SECONDS = 60.0
# Drop idle IPs every so often so the dict does not grow forever.
SWEEP_EVERY_SECONDS = 300.0


class RateLimiter:
    """Sliding window: at most `limit` allowed hits per `window` seconds per key."""

    def __init__(self, limit: int, window: float = WINDOW_SECONDS, clock: Callable[[], float] = time.monotonic):
        self.limit = limit
        self.window = window
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._last_sweep = clock()

    def hit(self, key: str) -> float:
        """Record a hit. Returns 0 if allowed, else seconds until the next one is allowed.

        Rejected hits are not recorded, so retrying while limited does not extend the wait.
        """
        now = self._clock()
        with self._lock:
            if now - self._last_sweep > SWEEP_EVERY_SECONDS:
                self._sweep(now)
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return self.window - (now - hits[0])
            hits.append(now)
            return 0.0

    def _sweep(self, now: float) -> None:
        self._last_sweep = now
        for key in [k for k, h in self._hits.items() if not h or now - h[-1] >= self.window]:
            del self._hits[key]


def is_scan_request(method: str, path: str) -> bool:
    return method == "POST" and path.startswith(SCAN_PATH_PREFIX)


def retry_after_header(wait: float) -> str:
    return str(max(1, math.ceil(wait)))
