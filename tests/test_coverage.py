"""M2: coverage states and the status line never hide missing coverage."""

from __future__ import annotations

from homesoc import status
from homesoc.rules import load_rules

ALL_READABLE = {
    "system": "readable",
    "security": "readable",
    "application": "readable",
    "microsoft-windows-taskscheduler/operational": "readable",
    "microsoft-windows-windows defender/operational": "readable",
}


def test_full_coverage():
    cov = status.coverage(load_rules(), ALL_READABLE)
    assert set(cov.values()) == {status.ACTIVE}
    assert status.active_count(cov) == (6, 6)


def test_default_windows_coverage_is_two_of_six():
    states = {**ALL_READABLE, "security": "unreadable", "microsoft-windows-taskscheduler/operational": "disabled"}
    cov = status.coverage(load_rules(), states)
    assert cov == {
        "HSOC-001": status.ACTIVE,
        "HSOC-002": status.BLIND,
        "HSOC-003": status.BLIND,
        "HSOC-004": status.BLIND,
        "HSOC-005": status.PARTIAL,
        "HSOC-006": status.ACTIVE,
    }
    assert status.active_count(cov) == (2, 6)


def test_status_levels():
    assert status.status_level([]) == status.CLEAR
    assert status.status_level(["low"]) == status.REVIEW
    assert status.status_level(["medium", "low"]) == status.REVIEW
    assert status.status_level(["low", "high"]) == status.ACTION


def test_status_text_never_bare_all_clear_when_blind():
    assert status.status_text(status.CLEAR, 6, 6) == "All clear"
    assert status.status_text(status.CLEAR, 2, 6) == "All clear · 2 of 6 rules active"
    assert status.status_text(status.ACTION, 5, 6) == "Action needed · 5 of 6 rules active"
    assert status.status_text(status.NO_SCAN, 0, 6) == "No scans yet"


def test_fix_hints():
    assert "Task Scheduler" in status.fix_hint("Microsoft-Windows-TaskScheduler/Operational", "disabled")
    assert "Security log" in status.fix_hint("Security", "unreadable")
    assert status.fix_hint("System", "readable") == ""
