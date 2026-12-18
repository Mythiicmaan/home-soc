"""M3: the scheduled task's due logic (DECISIONS D3)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from helpers import service_event, write_events
from homesoc import schedule
from homesoc.collectors import FixtureCollector
from homesoc.scan import run_scan

TZ = timezone(timedelta(hours=-5))


def local(day: int, hour: int, minute: int = 0) -> datetime:
    return datetime(2026, 12, day, hour, minute, tzinfo=TZ)


def test_last_due_and_next_run():
    assert schedule.last_due(local(18, 7), TZ) == local(18, 6)
    assert schedule.last_due(local(18, 5), TZ) == local(17, 6)
    assert schedule.last_due(local(18, 6), TZ) == local(18, 6)
    assert schedule.next_run(local(18, 7), TZ) == local(19, 6)
    assert schedule.next_run(local(18, 5), TZ) == local(18, 6)


def test_daily_run_always_scans_even_after_an_evening_manual_scan():
    assert schedule.is_due(local(17, 23), local(18, 6), TZ)
    assert schedule.is_due(local(17, 6), local(18, 6), TZ)


def test_late_daily_run_still_scans():
    assert schedule.is_due(local(17, 6, 1), local(18, 9), TZ)


def test_logon_after_morning_scan_skips():
    assert not schedule.is_due(local(18, 6, 1), local(18, 7), TZ)
    assert not schedule.is_due(local(18, 6, 1), local(18, 20), TZ)


def test_logon_before_six_with_recent_scan_skips():
    # Last scan 23 hours ago, but after yesterday's 06:00: not over 24 hours old.
    assert not schedule.is_due(local(17, 6, 5), local(18, 5), TZ)


def test_logon_catch_up_after_days_off():
    assert schedule.is_due(local(15, 6), local(18, 14), TZ)
    assert schedule.is_due(None, local(18, 14), TZ)


def test_scheduled_window_clamps():
    now = local(18, 6)
    assert schedule.scheduled_window(None, now) == timedelta(hours=24)
    assert schedule.scheduled_window(now - timedelta(hours=2), now) == timedelta(hours=24)
    assert schedule.scheduled_window(now - timedelta(days=3), now) == timedelta(days=3, minutes=10)
    assert schedule.scheduled_window(now - timedelta(days=90), now) == timedelta(days=30)


def test_scheduled_scan_skips_when_not_due(tmp_path, monkeypatch):
    monkeypatch.setattr(schedule, "_local", lambda value, tz: value.astimezone(TZ))
    folder = write_events(tmp_path / "fx", [service_event(1, "now-1h")])
    collector = FixtureCollector(folder)
    first = run_scan(scheduled=True, collector=collector, now=local(18, 6, 0).astimezone(timezone.utc), mailer=lambda r: "sent")
    assert not first.skipped and first.kind == "scheduled"
    second = run_scan(scheduled=True, collector=collector, now=local(18, 7).astimezone(timezone.utc), mailer=lambda r: "sent")
    assert second.skipped
    third = run_scan(scheduled=True, collector=collector, now=local(19, 6).astimezone(timezone.utc), mailer=lambda r: "sent")
    assert not third.skipped
