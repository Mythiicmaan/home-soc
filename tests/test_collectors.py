"""M2: event parsing, the fixture collector, and the (mocked) PowerShell collector.

The PowerShell collector is never actually run in tests: it would read this
PC's live event logs. A fake runner stands in for subprocess.run.
"""

from __future__ import annotations

import json
import re
import subprocess
from datetime import timedelta
from types import SimpleNamespace

from helpers import NOW, ev, service_event, write_events
from homesoc.collectors import FixtureCollector, PowerShellCollector, SCRIPT
from homesoc.events import event_from_dict, parse_event_xml
from homesoc.timeutil import parse_duration, parse_time


def test_parse_eventdata_xml(fixtures_dir):
    parsed = parse_event_xml((fixtures_dir / "xml" / "7045.xml").read_text(encoding="utf-8"))
    assert parsed["provider"] == "Service Control Manager"
    assert parsed["event_id"] == 7045
    assert parsed["record_id"] == 88412
    assert parsed["log"] == "System"
    assert parsed["data"]["ServiceName"] == "ContosoUpdate"
    assert parsed["data"]["ImagePath"] == '"C:\\Program Files\\Contoso\\update.exe" -svc'


def test_parse_userdata_xml(fixtures_dir):
    parsed = parse_event_xml((fixtures_dir / "xml" / "104.xml").read_text(encoding="utf-8"))
    assert parsed["event_id"] == 104
    assert parsed["data"]["Channel"] == "Application"
    assert parsed["data"]["SubjectUserName"] == "alex"


def test_event_from_collector_shape(fixtures_dir):
    xml = (fixtures_dir / "xml" / "7045.xml").read_text(encoding="utf-8")
    event = event_from_dict({"Log": "System", "Id": 7045, "RecordId": 88412, "TimeCreated": "2026-12-17T21:14:03.5551234Z", "Provider": "Service Control Manager", "Xml": xml})
    assert event.get("ServiceName") == "ContosoUpdate"
    assert event.get("_log") == "System"
    assert event.time.isoformat().startswith("2026-12-17T21:14:03.555123")
    assert event.key == ("system", 88412)


def test_time_helpers():
    assert parse_duration("24h") == timedelta(hours=24)
    assert parse_duration("7d") == timedelta(days=7)
    assert parse_time("now-2h30m", now=NOW) == NOW - timedelta(hours=2, minutes=30)
    assert parse_time("now", now=NOW) == NOW


def test_fixture_collector_filters_by_log_id_and_time(tmp_path):
    folder = write_events(tmp_path / "fx", [
        service_event(1, "now-1h"),
        service_event(2, "now-30h"),  # outside the 24h window
        ev("System", 7036, 3, "now-1h", "Service Control Manager"),  # not asked for
        ev("Security", 4720, 4, "now-1h", "Microsoft-Windows-Security-Auditing", TargetUserName="x"),
    ], logstate={"Security": "unreadable"})
    result = FixtureCollector(folder).collect({"System": {7045}, "Security": {4720}}, NOW - timedelta(hours=24), NOW)
    assert [e.record_id for e in result.events] == [1]
    assert result.states() == {"system": "readable", "security": "unreadable"}


class FakeRunner:
    def __init__(self, stdout: str = "", returncode: int = 0, stderr: str = "", exc: Exception | None = None):
        self.stdout, self.returncode, self.stderr, self.exc = stdout, returncode, stderr, exc
        self.calls = []

    def __call__(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs))
        if self.exc:
            raise self.exc
        return SimpleNamespace(stdout=self.stdout.encode("utf-8"), stderr=self.stderr.encode("utf-8"), returncode=self.returncode)


def test_powershell_collector_parses_output(fixtures_dir):
    xml = (fixtures_dir / "xml" / "7045.xml").read_text(encoding="utf-8")
    output = {
        "version": 1,
        "logs": [
            {"name": "System", "state": "readable", "error": "", "events": {"Log": "System", "Id": 7045, "RecordId": 88412, "TimeCreated": "2026-12-17T21:14:03.5551234Z", "Provider": "Service Control Manager", "Xml": xml}},
            {"name": "Security", "state": "unreadable", "error": "Attempted to perform an unauthorized operation.", "events": []},
            {"name": "Microsoft-Windows-TaskScheduler/Operational", "state": "disabled", "error": "", "events": None},
        ],
    }
    runner = FakeRunner(stdout="\ufeff" + json.dumps(output))
    queries = {"System": {7045}, "Security": {4720}, "Microsoft-Windows-TaskScheduler/Operational": {106}}
    result = PowerShellCollector(runner=runner).collect(queries, NOW - timedelta(hours=24), NOW)

    assert [e.get("ServiceName") for e in result.events] == ["ContosoUpdate"]
    assert result.states() == {"system": "readable", "security": "unreadable", "microsoft-windows-taskscheduler/operational": "disabled"}

    cmd, kwargs = runner.calls[0]
    assert cmd[-2:] == ["-File", str(SCRIPT)]
    assert "-EncodedCommand" not in cmd
    request = json.loads(kwargs["env"]["HOMESOC_REQUEST"])
    assert request["logs"][0] == {"name": "System", "ids": [7045]}
    assert kwargs["timeout"] > 0


def test_powershell_collector_failure_marks_logs_error():
    runner = FakeRunner(stdout="", returncode=1, stderr="something broke\nmore")
    result = PowerShellCollector(runner=runner).collect({"System": {7045}}, NOW - timedelta(hours=1), NOW)
    assert result.states() == {"system": "error"}
    assert "something broke" in result.error


def test_powershell_collector_timeout():
    runner = FakeRunner(exc=subprocess.TimeoutExpired(cmd="powershell", timeout=1))
    result = PowerShellCollector(timeout=1, runner=runner).collect({"System": {7045}}, NOW - timedelta(hours=1), NOW)
    assert "timed out" in result.error


def test_collector_script_is_read_only():
    text = SCRIPT.read_text(encoding="utf-8").lower()
    for forbidden in ("clear-eventlog", "wevtutil", "remove-", "set-", "limit-eventlog", "invoke-expression"):
        assert forbidden not in text
    assert "get-winevent" in text


def test_collector_script_reads_events_without_the_settings_lookup():
    # Event Log Readers may read Security events but not that log's settings.
    # Get-WinEvent needs the settings, so it must not be what reads events.
    text = SCRIPT.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert re.findall(r"Get-WinEvent\s+(\S+)", code) == ["-ListLog"]
    assert "Eventing.Reader.EventLogReader($query)" in code
    # a refused settings lookup alone must not mark the log unreadable
    assert "if ($state -eq 'unreadable') {" in code
    assert "$settingsDenied = $true" in code
    assert "($ids.Count -gt 0 -or $settingsDenied)" in code
