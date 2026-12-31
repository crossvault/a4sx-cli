"""Shared sliding-window hourly turn-cap rate gate for a4sx integrations.

Pure stdlib Python source of truth for integration targets. Never imported across
install boundaries at runtime; stamped into self-contained target modules by
`tools/stamp_integrations_shared.py`.
"""
from __future__ import annotations

from collections import deque
import time
from typing import Callable

#: fixed text
RATE_LIMITED_NOTICE = (
    "Turn skipped: this cell has reached its limit of {n} turns per hour."
)
#: fixed text
RATE_LIMITED_NEXT_TURN_SUFFIX = " The next turn can run at {time} UTC."


def format_rate_limited_notice(limit: int, next_turn_utc: str | None = None) -> str:
    """Format the approved hourly turn-cap notice; append UTC time only when known."""
    base = RATE_LIMITED_NOTICE.format(n=limit)
    if next_turn_utc:
        return base + RATE_LIMITED_NEXT_TURN_SUFFIX.format(time=next_turn_utc)
    return base


class SlidingHourlyRateGate:
    """Sliding 60-minute turn-budget limiter with optional wall-clock UTC next-turn reporting."""

    def __init__(
        self,
        max_turns_per_hour: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] | None = None,
    ) -> None:
        if not (isinstance(max_turns_per_hour, int) and not isinstance(max_turns_per_hour, bool) and max_turns_per_hour >= 1):
            raise ValueError("max_turns_per_hour must be an integer >= 1")
        self.max_turns_per_hour = max_turns_per_hour
        self._clock = clock
        self._wall_clock = wall_clock
        self._timestamps: deque[float] = deque()

    def prune(self, now: float | None = None) -> None:
        cur = self._clock() if now is None else now
        cutoff = cur - 3600.0
        while self._timestamps and self._timestamps[0] <= cutoff:
            self._timestamps.popleft()

    def turns_in_last_hour(self) -> int:
        self.prune()
        return len(self._timestamps)

    def consume(self) -> bool:
        now = self._clock()
        self.prune(now)
        if len(self._timestamps) >= self.max_turns_per_hour:
            return False
        self._timestamps.append(now)
        return True

    def next_turn_utc(self) -> str | None:
        if self._wall_clock is None or not self._timestamps:
            return None
        wait_seconds = max(0.0, (self._timestamps[0] + 3600.0) - self._clock())
        next_ts = self._wall_clock() + wait_seconds
        return time.strftime("%H:%M", time.gmtime(next_ts))

    def limit_notice(self) -> str:
        return format_rate_limited_notice(self.max_turns_per_hour, self.next_turn_utc())
