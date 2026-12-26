"""Deterministic monotonic VirtualClock for reproducible audit and RTB timestamps."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

DEFAULT_EPOCH = datetime(2026, 12, 26, 0, 0, 0, tzinfo=timezone.utc)


class ClockSpoofError(ValueError):
    """Raised when a caller attempts to roll VirtualClock backward."""


class VirtualClock:
    """Monotonic UTC clock preventing backward timestamp spoofing."""

    def __init__(self, start: datetime | None = None) -> None:
        if start is None:
            current = DEFAULT_EPOCH
        elif start.tzinfo is None:
            current = start.replace(tzinfo=timezone.utc)
        else:
            current = start.astimezone(timezone.utc)
        self._current: datetime = current
        self._high_water: datetime = current

    def now(self) -> datetime:
        return self._current

    def now_iso(self) -> str:
        return self._current.strftime("%Y-%m-%dT%H:%M:%SZ")

    def advance_seconds(self, seconds: int | float) -> datetime:
        if seconds < 0:
            raise ClockSpoofError(f"negative clock jump forbidden: {seconds}")
        nxt = self._current + timedelta(seconds=float(seconds))
        self._current = nxt
        if nxt > self._high_water:
            self._high_water = nxt
        return self._current

    def set_time(self, target: datetime) -> datetime:
        norm = (
            target.replace(tzinfo=timezone.utc)
            if target.tzinfo is None
            else target.astimezone(timezone.utc)
        )
        if norm < self._high_water:
            raise ClockSpoofError(
                f"backward clock spoof forbidden: {norm.isoformat()} < {self._high_water.isoformat()}"
            )
        self._current = norm
        self._high_water = norm
        return self._current


_SHARED_CLOCK = VirtualClock()


def default_clock() -> VirtualClock:
    """Return the process-wide monotonic VirtualClock instance."""
    return _SHARED_CLOCK
