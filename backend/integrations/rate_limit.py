"""Bound sensitive integration actions in the current application process."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Callable, Deque, Dict, Hashable, Tuple


@dataclass(frozen=True)
class RateLimitExceeded(RuntimeError):
    retry_after_seconds: int

    def __str__(self) -> str:
        return "Too many integration actions. Try again shortly."


class ActionRateLimiter:
    """A deliberately small local limiter; hosted deployments can replace it."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._events: Dict[Tuple[Hashable, str], Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(
        self,
        identity: Hashable,
        action: str,
        *,
        limit: int,
        window_seconds: float,
    ) -> None:
        now = self._clock()
        cutoff = now - window_seconds
        key = (identity, action)
        with self._lock:
            events = self._events[key]
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= limit:
                retry_after = max(1, int(events[0] + window_seconds - now) + 1)
                raise RateLimitExceeded(retry_after)
            events.append(now)
            if not events:
                self._events.pop(key, None)

