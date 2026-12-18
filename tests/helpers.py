"""Test helpers for building fake events. Nothing here reads real logs."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from homesoc.events import Event, event_from_dict

# A fixed "now" so relative fixture times ("now-2h") are deterministic.
NOW = datetime(2026, 12, 18, 7, 0, tzinfo=timezone.utc)


def load_events(raw_events: list[dict], now: datetime = NOW) -> list[Event]:
    return [event_from_dict(raw, now=now) for raw in raw_events]


def rule_fixture(fixtures_dir: Path, rule_id: str) -> dict:
    return json.loads((fixtures_dir / "rules" / f"{rule_id}.json").read_text(encoding="utf-8"))


def write_events(folder: Path, raw_events: list[dict], name: str = "events.json", logstate: dict | None = None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(json.dumps(raw_events), encoding="utf-8")
    if logstate is not None:
        (folder / "_logstate.json").write_text(json.dumps(logstate), encoding="utf-8")
    return folder


def ev(log: str, event_id: int, record_id: int, time: str, provider: str, **data: str) -> dict:
    return {"Log": log, "Id": event_id, "RecordId": record_id, "TimeCreated": time, "Provider": provider, "Data": data}


def service_event(record_id: int, time: str = "now-1h", name: str = "ContosoUpdate", image: str = r"C:\Program Files\Contoso\update.exe") -> dict:
    return ev("System", 7045, record_id, time, "Service Control Manager", ServiceName=name, ImagePath=image)


def defender_event(record_id: int, time: str = "now-1h", threat: str = "Trojan:Win32/FakeDemo.A") -> dict:
    return ev(
        "Microsoft-Windows-Windows Defender/Operational",
        1116,
        record_id,
        time,
        "Microsoft-Windows-Windows Defender",
        **{"Threat Name": threat, "Path": r"file:_C:\ProgramData\Contoso\invoice.pdf.exe", "Severity Name": "Severe"},
    )


def task_event(record_id: int, time: str = "now-1h", name: str = r"\Contoso\NightlySync") -> dict:
    return ev("Microsoft-Windows-TaskScheduler/Operational", 106, record_id, time, "Microsoft-Windows-TaskScheduler", TaskName=name, UserContext=r"DESKTOP-DEMO\alex")


def failed_logon(record_id: int, time: str, user: str = "admin", ip: str = "203.0.113.45") -> dict:
    return ev("Security", 4625, record_id, time, "Microsoft-Windows-Security-Auditing", TargetUserName=user, IpAddress=ip)
