"""Run a scan end to end, and compute the current status for the app and CLI.

collect -> dedupe -> match rules -> skip claimed events -> baseline check ->
store findings -> status + coverage -> email (new findings only) -> report.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

from homesoc import paths, schedule
from homesoc.collectors import EXTRA_LOGS, Collector, PowerShellCollector
from homesoc.detect import detect
from homesoc.lock import ScanLock
from homesoc.rules import Rule, load_rules, queries_for
from homesoc.status import (
    NO_SCAN,
    STEP_SECURITY,
    active_count,
    coverage,
    status_level,
    status_text,
)
from homesoc.store import NEW, SUPPRESSED, FindingRow, ScanRow, Store
from homesoc.timeutil import utcnow

log = logging.getLogger(__name__)

DEFAULT_WINDOW = timedelta(hours=24)
BASELINE_WINDOW = timedelta(days=7)

# (scan result) -> short outcome text. Defaults to notify.send_scan_email.
Mailer = Callable[["ScanResult"], str]


@dataclass
class ScanResult:
    scan_id: int | None = None
    kind: str = "manual"
    source: str = "live"
    skipped: bool = False
    message: str = ""
    finished: datetime = field(default_factory=utcnow)
    window: timedelta = DEFAULT_WINDOW
    window_start: datetime = field(default_factory=utcnow)
    events_scanned: int = 0
    new_findings: list[FindingRow] = field(default_factory=list)
    suppressed: int = 0
    level: str = NO_SCAN
    status_text: str = ""
    active: int = 0
    total: int = 0
    coverage: dict[str, str] = field(default_factory=dict)
    logs: dict[str, tuple[str, str, int]] = field(default_factory=dict)
    security_note: str = ""
    email: str = ""
    report_path: Path | None = None
    error: str = ""


@dataclass
class Snapshot:
    level: str
    text: str
    active: int
    total: int
    last_scan: ScanRow | None
    next_run: datetime
    logs: dict[str, tuple[str, str, int]]
    coverage: dict[str, str]
    open_findings: list[FindingRow]
    security_note: str
    hit_counts: dict[str, int]


def security_note(logs: dict[str, tuple[str, str, int]]) -> str:
    for name, (state, _error, _count) in logs.items():
        if name.lower() == "security" and state != "readable":
            if state == "unreadable":
                return (
                    "The Security log is not readable by your account, so failed sign-in bursts, "
                    f"new accounts and Security-log clearing can't be seen. Fix: {STEP_SECURITY} "
                    "(join Event Log Readers, then sign out and back in)."
                )
            return f"The Security log could not be read ({state}). See README Troubleshooting."
    return ""


def _logs_from_rows(rows) -> dict[str, tuple[str, str, int]]:
    return {r["log"]: (r["state"], r["error"] or "", r["events"]) for r in rows}


def snapshot(rules: list[Rule] | None = None, now: datetime | None = None, store: Store | None = None) -> Snapshot:
    """What the hero card shows right now, from the database (no scanning)."""
    rules = rules or load_rules()
    now = now or utcnow()
    own = store is None
    store = store or Store()
    try:
        last = store.last_scan(completed=True)
        logs = _logs_from_rows(store.log_status(last.id)) if last else {}
        cov = coverage(rules, {name.lower(): v[0] for name, v in logs.items()}) if last else {r.id: "blind" for r in rules}
        active, total = active_count(cov)
        open_rows = store.open_findings()
        level = status_level(r.severity for r in open_rows) if last else NO_SCAN
        return Snapshot(
            level=level,
            text=status_text(level, active, total),
            active=active,
            total=total,
            last_scan=last,
            next_run=schedule.next_run(now),
            logs=logs,
            coverage=cov,
            open_findings=open_rows,
            security_note=security_note(logs),
            hit_counts=store.hit_counts(),
        )
    finally:
        if own:
            store.close()


def _default_mailer(result: ScanResult) -> str:
    from homesoc.notify import send_scan_email

    return send_scan_email(result)


def run_scan(
    *,
    kind: str = "manual",
    since: timedelta | None = None,
    scheduled: bool = False,
    collector: Collector | None = None,
    rules: list[Rule] | None = None,
    now: datetime | None = None,
    baseline: bool = False,
    mailer: Mailer | None = None,
    send_email: bool = True,
) -> ScanResult:
    """Run one scan under the shared lock. Raises lock.ScanBusy if one is running."""
    from homesoc.report import write_report

    now = now or utcnow()
    rules = rules or load_rules()
    collector = collector or PowerShellCollector()
    paths.ensure_dirs()

    with ScanLock(), Store() as store:
        if scheduled:
            kind = "scheduled"
            last = store.last_scan(completed=True)
            if not schedule.is_due(last.finished_at if last else None, now):
                return ScanResult(kind=kind, skipped=True, message="Not due: a scan already ran since the last 06:00.")
            since = schedule.scheduled_window(last.started_at if last else None, now)
        if baseline:
            kind = "baseline"
            since = since or BASELINE_WINDOW
        since = since or DEFAULT_WINDOW
        window_start = now - since

        scan_id = store.start_scan(kind, collector.name, now, window_start)
        result = ScanResult(scan_id=scan_id, kind=kind, source=collector.name, finished=now, window=since, window_start=window_start)
        try:
            collected = collector.collect(queries_for(rules, EXTRA_LOGS), window_start, now)
            store.record_log_status(scan_id, collected)
            result.error = collected.error
            result.events_scanned = len(collected.events)
            result.logs = {name: (r.state, r.error, len(r.events)) for name, r in collected.logs.items()}

            for detection in detect(rules, collected.events, claimed=store.is_claimed):
                if baseline:
                    store.add_baseline(detection.rule.id, detection.fingerprint, now, source="baseline scan")
                    state = SUPPRESSED
                elif store.is_baselined(detection.rule.id, detection.fingerprint):
                    state = SUPPRESSED
                else:
                    state = NEW
                finding_id = store.add_finding(scan_id, detection, state, now)
                store.claim(detection, finding_id, scan_id)
                if state == NEW:
                    result.new_findings.append(store.get_finding(finding_id))
                else:
                    result.suppressed += 1
            store.commit()
            store.prune_seen(now)

            result.coverage = coverage(rules, collected.states())
            result.active, result.total = active_count(result.coverage)
            result.level = status_level(r.severity for r in store.open_findings())
            result.status_text = status_text(result.level, result.active, result.total)
            result.security_note = security_note(result.logs)

            stamp = now.astimezone().strftime("%Y%m%d-%H%M%S")
            result.report_path = paths.reports_dir() / f"scan-{stamp}-{scan_id}.md"
            if not result.new_findings:
                result.email = "not needed (no new findings)"
            elif baseline:
                result.email = "not sent (baseline scan)"
            elif not send_email:
                result.email = "not sent (--no-email)"
            else:
                try:
                    result.email = (mailer or _default_mailer)(result)
                except Exception as exc:  # never let email break a scan
                    log.exception("Email step failed")
                    result.email = f"failed: {type(exc).__name__}"
            result.report_path = write_report(result, rules)
        except Exception as exc:
            log.exception("Scan %s failed", scan_id)
            result.error = f"{type(exc).__name__}: {exc}"
            store.finish_scan(scan_id, now, error=result.error)
            raise
        store.finish_scan(
            scan_id,
            now,
            events_scanned=result.events_scanned,
            new_findings=len(result.new_findings),
            suppressed=result.suppressed,
            level=result.level,
            status_text=result.status_text,
            active_rules=result.active,
            total_rules=result.total,
            report_path=str(result.report_path) if result.report_path else None,
            email_result=result.email,
            error=result.error or None,
        )
        log.info(
            "Scan %s (%s): %s; %d events, %d new, %d baselined; email: %s",
            scan_id, kind, result.status_text, result.events_scanned, len(result.new_findings), result.suppressed, result.email,
        )
        return result
