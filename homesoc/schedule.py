"""When the scheduled task should scan, and how far back.

The Task Scheduler task "HomeSOC Scan" has two triggers (daily at 06:00 and
at logon) and one action, `homesoc scan --scheduled`. Task Scheduler can't
tell the action which trigger fired, so this module decides (DECISIONS D3):
a scheduled run scans only if no scan has finished since the most recent
06:00. The daily run therefore always scans, and the logon run only scans when
the daily one is overdue (for example after the PC was off).
"""

from __future__ import annotations

from datetime import datetime, time, timedelta, tzinfo

DAILY_AT = time(6, 0)
OVERLAP = timedelta(minutes=10)
MIN_WINDOW = timedelta(hours=24)
MAX_WINDOW = timedelta(days=30)


def _local(value: datetime, tz: tzinfo | None) -> datetime:
    return value.astimezone(tz) if tz else value.astimezone()


def last_due(now: datetime, tz: tzinfo | None = None) -> datetime:
    """The most recent 06:00 at or before now (local time)."""
    local = _local(now, tz)
    today = local.replace(hour=DAILY_AT.hour, minute=DAILY_AT.minute, second=0, microsecond=0)
    return today if local >= today else today - timedelta(days=1)


def next_run(now: datetime, tz: tzinfo | None = None) -> datetime:
    """The next 06:00 after now (local time)."""
    return last_due(now, tz) + timedelta(days=1)


def is_due(last_finished: datetime | None, now: datetime, tz: tzinfo | None = None) -> bool:
    if last_finished is None:
        return True
    return _local(last_finished, tz) < last_due(now, tz)


def scheduled_window(last_started: datetime | None, now: datetime) -> timedelta:
    """Scan back to the last scan (plus overlap), at least 24 hours, at most 30 days."""
    if last_started is None:
        return MIN_WINDOW
    span = now - last_started + OVERLAP
    return max(MIN_WINDOW, min(MAX_WINDOW, span))
