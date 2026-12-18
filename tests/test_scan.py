"""M3: dedupe, baseline, dismiss, status logic, coverage, reports and the lock."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

import pytest

from helpers import NOW, defender_event, failed_logon, service_event, task_event, write_events
from homesoc import status
from homesoc.collectors import CollectResult, FixtureCollector, LogResult
from homesoc.lock import ScanBusy, ScanLock
from homesoc.scan import run_scan, snapshot
from homesoc.store import Store

REPO = Path(__file__).resolve().parent.parent
DAY = timedelta(hours=24)


class FakeMailer:
    def __init__(self):
        self.calls = []

    def __call__(self, result):
        self.calls.append(result)
        return "sent"


def scan(folder, now=NOW, since=DAY, mailer=None, **kwargs):
    return run_scan(collector=FixtureCollector(folder), now=now, since=since, mailer=mailer or FakeMailer(), **kwargs)


def at(hours_before_now: float) -> str:
    """Absolute ISO time relative to NOW, so the same event looks identical in every scan."""
    return (NOW - timedelta(hours=hours_before_now)).isoformat()


def test_overlapping_scans_give_one_finding_and_one_email(tmp_path):
    folder = write_events(tmp_path / "fx", [service_event(1, at(1))])
    mailer = FakeMailer()
    first = scan(folder, now=NOW, mailer=mailer)
    second = scan(folder, now=NOW + timedelta(hours=2), mailer=mailer)  # windows overlap

    assert len(first.new_findings) == 1
    assert second.new_findings == []
    assert len(mailer.calls) == 1
    assert second.email == "not needed (no new findings)"
    with Store() as store:
        assert len(store.findings()) == 1


def test_new_event_with_same_fingerprint_alerts_again(tmp_path):
    folder = tmp_path / "fx"
    write_events(folder, [service_event(1, at(5))])
    scan(folder)
    write_events(folder, [service_event(1, at(5)), service_event(2, at(1))])
    again = scan(folder, now=NOW + timedelta(minutes=30))
    assert [f.rule_id for f in again.new_findings] == ["HSOC-001"]


def test_baseline_scan_then_same_fingerprint_is_all_clear(tmp_path):
    folder = tmp_path / "fx"
    write_events(folder, [service_event(1, at(30))])
    mailer = FakeMailer()
    learned = scan(folder, now=NOW, since=timedelta(days=7), baseline=True, mailer=mailer)
    assert learned.suppressed == 1 and learned.new_findings == []

    write_events(folder, [service_event(2, at(1))])  # same service reinstalled: same fingerprint
    result = scan(folder, now=NOW + timedelta(hours=1), mailer=mailer)
    assert result.new_findings == []
    assert result.suppressed == 1
    assert result.status_text == "All clear"
    assert mailer.calls == []


def test_add_to_baseline_silences_future_matches(tmp_path):
    folder = tmp_path / "fx"
    write_events(folder, [task_event(1, at(2))])
    first = scan(folder)
    assert first.status_text == "Review"
    with Store() as store:
        store.add_to_baseline(first.new_findings[0].id, NOW)
    assert snapshot(now=NOW).text == "All clear"

    write_events(folder, [task_event(2, at(0.5))])
    later = scan(folder, now=NOW + timedelta(hours=1))
    assert later.new_findings == [] and later.suppressed == 1


def test_dismiss_hides_only_that_finding(tmp_path):
    folder = tmp_path / "fx"
    write_events(folder, [task_event(1, at(2))])
    first = scan(folder)
    with Store() as store:
        store.dismiss(first.new_findings[0].id, NOW)
    assert snapshot(now=NOW).text == "All clear"

    write_events(folder, [task_event(2, at(0.5))])
    later = scan(folder, now=NOW + timedelta(hours=1))
    assert len(later.new_findings) == 1
    assert later.status_text == "Review"


@pytest.mark.parametrize(
    "events, expected",
    [
        ([], "All clear"),
        ([task_event(1, at(1))], "Review"),
        ([service_event(1, at(1))], "Review"),
        ([task_event(1, at(1)), defender_event(2, at(1))], "Action needed"),
    ],
)
def test_status_logic(tmp_path, events, expected):
    folder = write_events(tmp_path / "fx", events)
    result = scan(folder)
    assert result.status_text == expected
    assert snapshot(now=NOW).text == expected


def test_unreviewed_high_finding_survives_a_quiet_scan(tmp_path):
    folder = tmp_path / "fx"
    write_events(folder, [defender_event(1, at(1))])
    assert scan(folder).status_text == "Action needed"
    quiet = scan(folder, now=NOW + timedelta(days=1))
    assert quiet.new_findings == []
    assert quiet.status_text == "Action needed"


def test_blind_rules_show_coverage_never_bare_all_clear(fixtures_dir):
    result = scan(fixtures_dir / "blind")
    assert result.new_findings == []  # the 4720 sits in the unreadable Security log
    assert result.status_text == "All clear · 2 of 6 rules active"
    assert result.coverage["HSOC-004"] == status.BLIND
    assert result.coverage["HSOC-005"] == status.PARTIAL
    assert "Security log is not readable" in result.security_note
    assert snapshot(now=NOW).text == "All clear · 2 of 6 rules active"


def test_burst_split_across_overlapping_scans(tmp_path):
    folder = tmp_path / "fx"
    # 6 failures a minute apart, ending right at the first scan: below the threshold of 10.
    early = [failed_logon(n, (NOW - timedelta(minutes=5 - n)).isoformat()) for n in range(6)]
    write_events(folder, early)
    assert scan(folder).new_findings == []

    # 5 more right after: 11 inside one 10-minute window, seen by the next scan.
    late_now = NOW + timedelta(minutes=10)
    more = [failed_logon(100 + n, (NOW + timedelta(minutes=n + 1)).isoformat()) for n in range(5)]
    write_events(folder, early + more)
    middle = scan(folder, now=late_now)
    assert [f.rule_id for f in middle.new_findings] == ["HSOC-003"]
    assert middle.new_findings[0].event_count == 11

    again = scan(folder, now=late_now + timedelta(minutes=30))
    assert again.new_findings == []


def test_report_is_written(fixtures_dir):
    result = scan(fixtures_dir / "demo")
    assert result.status_text == "Action needed"
    text = result.report_path.read_text(encoding="utf-8")
    assert "# HomeSOC scan report" in text
    assert "Action needed" in text
    assert "https://attack.mitre.org/techniques/T1204/002/" in text
    assert "## Logs" in text
    assert len(result.new_findings) == 4


class BrokenCollector:
    name = "live"

    def collect(self, queries, since, now):
        logs = {name: LogResult(log=name, state="error", error="PowerShell collector failed") for name in queries}
        return CollectResult(logs=logs, error="PowerShell collector failed")


def test_collector_failure_is_reported_not_hidden():
    result = run_scan(collector=BrokenCollector(), now=NOW, mailer=FakeMailer())
    assert result.error == "PowerShell collector failed"
    assert result.status_text == "All clear · 0 of 6 rules active"
    assert result.report_path.exists()


def test_snapshot_before_any_scan():
    snap = snapshot(now=NOW)
    assert snap.text == "No scans yet"
    assert snap.last_scan is None


def test_lock_refuses_second_scan_in_process(tmp_path):
    folder = write_events(tmp_path / "fx", [])
    with ScanLock():
        with pytest.raises(ScanBusy):
            scan(folder)
    assert scan(folder).status_text == "All clear"  # released afterwards


def test_lock_refuses_scan_while_another_process_holds_it(tmp_path, isolated_home):
    folder = write_events(tmp_path / "fx", [])
    holder = subprocess.Popen(
        [sys.executable, "-c", "import sys, time; from homesoc.lock import ScanLock\n"
         "with ScanLock():\n    print('locked', flush=True)\n    time.sleep(20)"],
        cwd=REPO, env={**os.environ, "HOMESOC_HOME": str(isolated_home)},
        stdout=subprocess.PIPE, text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "locked"
        with pytest.raises(ScanBusy):
            scan(folder)
    finally:
        holder.kill()
        holder.wait(timeout=10)
    time.sleep(0.2)
    assert scan(folder).status_text == "All clear"
