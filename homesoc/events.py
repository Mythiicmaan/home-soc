"""The event model, built from fixture JSON or from the XML that Get-WinEvent renders."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from homesoc.timeutil import parse_time

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# Pseudo-fields rules can use alongside real event data.
PSEUDO_FIELDS = {"_log", "_id", "_provider"}


@dataclass(frozen=True)
class Event:
    log: str
    event_id: int
    record_id: int
    time: datetime
    provider: str
    data: dict[str, str] = field(default_factory=dict, hash=False, compare=False)

    @property
    def key(self) -> tuple[str, int]:
        """Dedupe key: (log, EventRecordID)."""
        return (self.log.lower(), self.record_id)

    def get(self, name: str) -> str:
        if name == "_log":
            return self.log
        if name == "_id":
            return str(self.event_id)
        if name == "_provider":
            return self.provider
        return str(self.data.get(name, "") or "")


def _local(tag: str) -> str:
    return tag.split("}", 1)[-1]


def parse_event_xml(xml_text: str) -> dict[str, Any]:
    """Pull system fields and named data out of one event's XML.

    EventData/Data elements carry a Name attribute. UserData holds a single
    provider-specific element (e.g. LogFileCleared) whose children are fields.
    """
    root = ET.fromstring(xml_text)
    out: dict[str, Any] = {"data": {}}
    system = root.find(f"{_NS}System")
    if system is not None:
        provider = system.find(f"{_NS}Provider")
        if provider is not None:
            out["provider"] = provider.get("Name", "")
        event_id = system.find(f"{_NS}EventID")
        if event_id is not None and event_id.text:
            out["event_id"] = int(event_id.text)
        record = system.find(f"{_NS}EventRecordID")
        if record is not None and record.text:
            out["record_id"] = int(record.text)
        created = system.find(f"{_NS}TimeCreated")
        if created is not None and created.get("SystemTime"):
            out["time"] = created.get("SystemTime")
        channel = system.find(f"{_NS}Channel")
        if channel is not None and channel.text:
            out["log"] = channel.text
    event_data = root.find(f"{_NS}EventData")
    if event_data is not None:
        for index, item in enumerate(event_data):
            name = item.get("Name") or f"Data{index}"
            out["data"][name] = (item.text or "").strip()
    user_data = root.find(f"{_NS}UserData")
    if user_data is not None:
        for container in user_data:
            for item in container:
                out["data"][_local(item.tag)] = (item.text or "").strip()
    return out


def event_from_dict(raw: dict[str, Any], now: datetime | None = None) -> Event:
    """Build an Event from collector output or a fixture.

    Accepts Log/LogName, Id, RecordId, TimeCreated, Provider/ProviderName and
    either a ready-made Data dictionary (fixtures) or Xml (live collector).
    """
    parsed: dict[str, Any] = {"data": {}}
    if raw.get("Xml"):
        parsed = parse_event_xml(raw["Xml"])
    data = dict(parsed.get("data", {}))
    data.update({str(k): "" if v is None else str(v) for k, v in (raw.get("Data") or {}).items()})
    log = raw.get("Log") or raw.get("LogName") or parsed.get("log") or ""
    event_id = raw.get("Id", parsed.get("event_id"))
    record_id = raw.get("RecordId", parsed.get("record_id"))
    time_text = raw.get("TimeCreated") or parsed.get("time")
    provider = raw.get("Provider") or raw.get("ProviderName") or parsed.get("provider") or ""
    if not log or event_id is None or record_id is None or not time_text:
        raise ValueError(f"Event is missing log, id, record id or time: {raw!r:.200}")
    return Event(
        log=str(log),
        event_id=int(event_id),
        record_id=int(record_id),
        time=parse_time(str(time_text), now=now),
        provider=str(provider),
        data=data,
    )
