"""Turn events into detections: one per rule and fingerprint, bursts for threshold rules."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Iterable

from homesoc.events import Event
from homesoc.rules import Rule, Threshold

# (rule, event) -> True if an earlier finding already claimed this event.
Claimed = Callable[[Rule, Event], bool]


@dataclass
class Detection:
    rule: Rule
    fingerprint: str
    events: list[Event]

    @property
    def first_time(self) -> datetime:
        return self.events[0].time

    @property
    def last_time(self) -> datetime:
        return self.events[-1].time

    @property
    def count(self) -> int:
        return len(self.events)

    @property
    def key_fields(self) -> dict[str, str]:
        return self.rule.key_values(self.events[-1])


def dedupe(events: Iterable[Event]) -> list[Event]:
    """One copy of each (log, EventRecordID), oldest first."""
    unique: dict[tuple[str, int], Event] = {}
    for event in events:
        unique.setdefault(event.key, event)
    return sorted(unique.values(), key=lambda e: (e.time, e.record_id))


def burst_members(events: list[Event], threshold: Threshold) -> list[Event]:
    """Events (sorted by time) that sit in any window holding >= count events."""
    members: set[int] = set()
    start = 0
    for end in range(len(events)):
        while events[end].time - events[start].time > threshold.window:
            start += 1
        if end - start + 1 >= threshold.count:
            members.update(range(start, end + 1))
    return [events[i] for i in sorted(members)]


def detect(rules: Iterable[Rule], events: Iterable[Event], claimed: Claimed | None = None) -> list[Detection]:
    claimed = claimed or (lambda rule, event: False)
    ordered = dedupe(events)
    detections: list[Detection] = []
    for rule in rules:
        matched = [event for event in ordered if rule.applies_to(event)]
        if not matched:
            continue
        if rule.threshold is None:
            groups: dict[str, list[Event]] = defaultdict(list)
            for event in matched:
                if not claimed(rule, event):
                    groups[rule.fingerprint_of(event)].append(event)
            detections.extend(Detection(rule, fp, evs) for fp, evs in groups.items())
        else:
            # Count every event in the window, even ones an earlier scan saw, so a
            # burst split across two overlapping scans is still caught. Report it
            # only if it holds at least one event no earlier finding claimed.
            by_group: dict[str, list[Event]] = defaultdict(list)
            for event in matched:
                by_group[rule.group_key(event)].append(event)
            for group_events in by_group.values():
                members = burst_members(group_events, rule.threshold)
                if members and any(not claimed(rule, e) for e in members):
                    detections.append(Detection(rule, rule.fingerprint_of(members[0]), members))
    return detections
