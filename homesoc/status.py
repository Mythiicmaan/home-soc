"""Status (All clear / Review / Action needed) and rule coverage (Active / Partial / Blind)."""

from __future__ import annotations

from typing import Iterable

from homesoc.rules import Rule

CLEAR, REVIEW, ACTION, NO_SCAN = "clear", "review", "action", "none"
HEADLINES = {
    CLEAR: "All clear",
    REVIEW: "Review",
    ACTION: "Action needed",
    NO_SCAN: "No scans yet",
}

ACTIVE, PARTIAL, BLIND = "active", "partial", "blind"
COVERAGE_LABELS = {ACTIVE: "Active", PARTIAL: "Partial", BLIND: "Blind"}

# What fixes a log HomeSOC can't read. Titles match the HUMAN-STEPS headings in README.md.
STEP_SECURITY = 'HUMAN-STEPS "Let HomeSOC read the Security log" (Event Log Readers, then sign out and back in)'
STEP_TASKS = 'HUMAN-STEPS "Turn on the Task Scheduler log"'


def status_level(open_severities: Iterable[str]) -> str:
    """Any high is Action needed; any low or medium is Review; none is All clear."""
    severities = {s.lower() for s in open_severities}
    if "high" in severities:
        return ACTION
    if severities:
        return REVIEW
    return CLEAR


def rule_coverage(rule: Rule, log_states: dict[str, str]) -> str:
    """Active if every source log is readable and enabled; Partial if some; Blind if none."""
    readable = [log_states.get(log.lower()) == "readable" for log in rule.logs]
    if all(readable):
        return ACTIVE
    if any(readable):
        return PARTIAL
    return BLIND


def coverage(rules: Iterable[Rule], log_states: dict[str, str]) -> dict[str, str]:
    return {rule.id: rule_coverage(rule, log_states) for rule in rules}


def active_count(cov: dict[str, str]) -> tuple[int, int]:
    return sum(1 for state in cov.values() if state == ACTIVE), len(cov)


def status_text(level: str, active: int, total: int) -> str:
    """Headline plus coverage. Never a bare "All clear" while any rule is not Active."""
    head = HEADLINES[level]
    if level == NO_SCAN:
        return head
    if active < total:
        return f"{head} · {active} of {total} rules active"
    return head


def fix_hint(log: str, state: str) -> str:
    name = log.lower()
    if state == "readable":
        return ""
    if state == "missing":
        return "This log does not exist on this PC."
    if state == "disabled":
        if name == "microsoft-windows-taskscheduler/operational":
            return STEP_TASKS
        return f'Windows has this log turned off. An admin can turn it on: wevtutil sl "{log}" /e:true'
    if state == "unreadable":
        return STEP_SECURITY
    return "The collector failed. See README Troubleshooting and the log in %LOCALAPPDATA%\\HomeSOC\\logs."
