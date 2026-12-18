"""Small time helpers: durations like "24h", ISO timestamps, and "now-2h" fixture times."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

_DURATION = re.compile(r"^\s*(\d+)\s*([smhd])\s*$", re.IGNORECASE)
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def parse_duration(text: str) -> timedelta:
    """Parse "90m", "24h", "7d", "30s" (one number, one unit)."""
    match = _DURATION.match(str(text))
    if not match:
        raise ValueError(f"Not a duration: {text!r} (use a number and s, m, h or d, e.g. 24h)")
    amount, unit = int(match.group(1)), match.group(2).lower()
    if amount <= 0:
        raise ValueError(f"Duration must be positive: {text!r}")
    return timedelta(**{_UNITS[unit]: amount})


def format_duration(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0 and seconds >= size:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_time(text: str, now: datetime | None = None) -> datetime:
    """Parse an ISO 8601 time, or a relative fixture time such as "now-2h15m"."""
    text = str(text).strip()
    if text.lower().startswith("now"):
        base = now or utcnow()
        rest = text[3:].strip()
        if not rest:
            return base
        sign = -1 if rest[0] == "-" else 1
        if rest[0] in "+-":
            rest = rest[1:]
        total = timedelta()
        for amount, unit in re.findall(r"(\d+)([smhd])", rest.lower()):
            total += timedelta(**{_UNITS[unit]: int(amount)})
        return base + sign * total
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def to_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def local_text(value: datetime | None) -> str:
    """Human-friendly local time for the UI and reports."""
    if value is None:
        return "never"
    return value.astimezone().strftime("%Y-%m-%d %H:%M")
