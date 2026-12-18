"""SQLite storage for scans, log status, findings, claimed events and the baseline."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

from homesoc import paths
from homesoc.collectors import CollectResult
from homesoc.detect import Detection
from homesoc.events import Event
from homesoc.rules import Rule
from homesoc.timeutil import parse_time, to_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    window_start TEXT NOT NULL,
    events_scanned INTEGER NOT NULL DEFAULT 0,
    new_findings INTEGER NOT NULL DEFAULT 0,
    suppressed INTEGER NOT NULL DEFAULT 0,
    level TEXT,
    status_text TEXT,
    active_rules INTEGER,
    total_rules INTEGER,
    report_path TEXT,
    email_result TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS log_status (
    scan_id INTEGER NOT NULL,
    log TEXT NOT NULL,
    state TEXT NOT NULL,
    error TEXT,
    events INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (scan_id, log)
);
CREATE TABLE IF NOT EXISTS seen_events (
    log TEXT NOT NULL,
    record_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    event_time TEXT NOT NULL,
    finding_id INTEGER NOT NULL,
    scan_id INTEGER NOT NULL,
    PRIMARY KEY (log, record_id, rule_id)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    severity TEXT NOT NULL,
    technique_id TEXT NOT NULL,
    first_time TEXT NOT NULL,
    last_time TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    key_fields TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    reviewed_at TEXT
);
CREATE INDEX IF NOT EXISTS findings_by_state ON findings (state);
CREATE INDEX IF NOT EXISTS findings_by_rule ON findings (rule_id, fingerprint);
CREATE TABLE IF NOT EXISTS baseline (
    rule_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    added_at TEXT NOT NULL,
    source TEXT,
    PRIMARY KEY (rule_id, fingerprint)
);
"""

# Finding states. Only NEW counts toward status and email.
NEW, DISMISSED, BASELINED, SUPPRESSED = "new", "dismissed", "baselined", "suppressed"
SEEN_RETENTION = timedelta(days=60)


@dataclass
class FindingRow:
    id: int
    scan_id: int
    rule_id: str
    title: str
    fingerprint: str
    severity: str
    technique_id: str
    first_time: datetime
    last_time: datetime
    event_count: int
    key_fields: dict[str, str]
    state: str
    created_at: datetime


@dataclass
class ScanRow:
    id: int
    kind: str
    source: str
    started_at: datetime
    finished_at: datetime | None
    window_start: datetime
    events_scanned: int
    new_findings: int
    suppressed: int
    level: str | None
    status_text: str | None
    active_rules: int | None
    total_rules: int | None
    report_path: str | None
    email_result: str | None
    error: str | None


def _dt(value: str | None) -> datetime | None:
    return parse_time(value) if value else None


class Store:
    def __init__(self, path: Path | None = None):
        self.path = path or paths.db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # Scans -----------------------------------------------------------------

    def start_scan(self, kind: str, source: str, started: datetime, window_start: datetime) -> int:
        cur = self.conn.execute(
            "INSERT INTO scans (kind, source, started_at, window_start) VALUES (?, ?, ?, ?)",
            (kind, source, to_iso(started), to_iso(window_start)),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def finish_scan(self, scan_id: int, finished: datetime, **fields) -> None:
        allowed = {
            "events_scanned", "new_findings", "suppressed", "level", "status_text",
            "active_rules", "total_rules", "report_path", "email_result", "error",
        }
        values = {k: v for k, v in fields.items() if k in allowed}
        values["finished_at"] = to_iso(finished)
        assignments = ", ".join(f"{key} = ?" for key in values)
        self.conn.execute(f"UPDATE scans SET {assignments} WHERE id = ?", (*values.values(), scan_id))
        self.conn.commit()

    def update_scan(self, scan_id: int, **fields) -> None:
        allowed = {"report_path", "email_result", "error"}
        values = {k: v for k, v in fields.items() if k in allowed}
        if values:
            assignments = ", ".join(f"{key} = ?" for key in values)
            self.conn.execute(f"UPDATE scans SET {assignments} WHERE id = ?", (*values.values(), scan_id))
            self.conn.commit()

    @staticmethod
    def _scan(row: sqlite3.Row) -> ScanRow:
        return ScanRow(
            id=row["id"], kind=row["kind"], source=row["source"],
            started_at=_dt(row["started_at"]), finished_at=_dt(row["finished_at"]),
            window_start=_dt(row["window_start"]), events_scanned=row["events_scanned"],
            new_findings=row["new_findings"], suppressed=row["suppressed"], level=row["level"],
            status_text=row["status_text"], active_rules=row["active_rules"], total_rules=row["total_rules"],
            report_path=row["report_path"], email_result=row["email_result"], error=row["error"],
        )

    def last_scan(self, completed: bool = True) -> ScanRow | None:
        where = "WHERE finished_at IS NOT NULL" if completed else ""
        row = self.conn.execute(f"SELECT * FROM scans {where} ORDER BY id DESC LIMIT 1").fetchone()
        return self._scan(row) if row else None

    def scans(self, limit: int = 50) -> list[ScanRow]:
        rows = self.conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [self._scan(r) for r in rows]

    def record_log_status(self, scan_id: int, collected: CollectResult) -> None:
        self.conn.executemany(
            "INSERT OR REPLACE INTO log_status (scan_id, log, state, error, events) VALUES (?, ?, ?, ?, ?)",
            [(scan_id, r.log, r.state, r.error, len(r.events)) for r in collected.logs.values()],
        )
        self.conn.commit()

    def log_status(self, scan_id: int) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM log_status WHERE scan_id = ? ORDER BY log", (scan_id,)).fetchall()

    # Events ----------------------------------------------------------------

    def is_claimed(self, rule: Rule, event: Event) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM seen_events WHERE log = ? AND record_id = ? AND rule_id = ?",
            (event.log.lower(), event.record_id, rule.id),
        ).fetchone()
        return row is not None

    def claim(self, detection: Detection, finding_id: int, scan_id: int) -> None:
        self.conn.executemany(
            "INSERT OR IGNORE INTO seen_events (log, record_id, rule_id, event_time, finding_id, scan_id) VALUES (?, ?, ?, ?, ?, ?)",
            [(e.log.lower(), e.record_id, detection.rule.id, to_iso(e.time), finding_id, scan_id) for e in detection.events],
        )

    def prune_seen(self, now: datetime) -> None:
        self.conn.execute("DELETE FROM seen_events WHERE event_time < ?", (to_iso(now - SEEN_RETENTION),))
        self.conn.commit()

    # Findings ----------------------------------------------------------------

    def add_finding(self, scan_id: int, detection: Detection, state: str, now: datetime) -> int:
        rule = detection.rule
        cur = self.conn.execute(
            """INSERT INTO findings (scan_id, rule_id, title, fingerprint, severity, technique_id,
                   first_time, last_time, event_count, key_fields, state, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                scan_id, rule.id, rule.title, detection.fingerprint, rule.severity, rule.technique_id,
                to_iso(detection.first_time), to_iso(detection.last_time), detection.count,
                json.dumps(detection.key_fields), state, to_iso(now),
            ),
        )
        return int(cur.lastrowid)

    def commit(self) -> None:
        self.conn.commit()

    @staticmethod
    def _finding(row: sqlite3.Row) -> FindingRow:
        return FindingRow(
            id=row["id"], scan_id=row["scan_id"], rule_id=row["rule_id"], title=row["title"],
            fingerprint=row["fingerprint"], severity=row["severity"], technique_id=row["technique_id"],
            first_time=_dt(row["first_time"]), last_time=_dt(row["last_time"]),
            event_count=row["event_count"], key_fields=json.loads(row["key_fields"] or "{}"),
            state=row["state"], created_at=_dt(row["created_at"]),
        )

    def get_finding(self, finding_id: int) -> FindingRow | None:
        row = self.conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return self._finding(row) if row else None

    def open_findings(self) -> list[FindingRow]:
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE state = ? ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, last_time DESC",
            (NEW,),
        ).fetchall()
        return [self._finding(r) for r in rows]

    def findings(self, limit: int = 300) -> list[FindingRow]:
        rows = self.conn.execute("SELECT * FROM findings ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [self._finding(r) for r in rows]

    def findings_for_scan(self, scan_id: int) -> list[FindingRow]:
        rows = self.conn.execute("SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()
        return [self._finding(r) for r in rows]

    def hit_counts(self) -> dict[str, int]:
        rows = self.conn.execute("SELECT rule_id, COUNT(*) AS n FROM findings GROUP BY rule_id").fetchall()
        return {r["rule_id"]: r["n"] for r in rows}

    def dismiss(self, finding_id: int, now: datetime) -> None:
        """Hide this one finding. Future matches still alert."""
        self.conn.execute(
            "UPDATE findings SET state = ?, reviewed_at = ? WHERE id = ? AND state = ?",
            (DISMISSED, to_iso(now), finding_id, NEW),
        )
        self.conn.commit()

    def add_to_baseline(self, finding_id: int, now: datetime) -> None:
        """Silence every future finding with this rule and fingerprint, and close open ones."""
        finding = self.get_finding(finding_id)
        if finding is None:
            return
        self.add_baseline(finding.rule_id, finding.fingerprint, now, source=f"finding {finding_id}")
        self.conn.execute(
            "UPDATE findings SET state = ?, reviewed_at = ? WHERE rule_id = ? AND fingerprint = ? AND state = ?",
            (BASELINED, to_iso(now), finding.rule_id, finding.fingerprint, NEW),
        )
        self.conn.commit()

    # Baseline ----------------------------------------------------------------

    def add_baseline(self, rule_id: str, fingerprint: str, now: datetime, source: str = "") -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO baseline (rule_id, fingerprint, added_at, source) VALUES (?, ?, ?, ?)",
            (rule_id, fingerprint, to_iso(now), source),
        )
        self.conn.commit()

    def is_baselined(self, rule_id: str, fingerprint: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM baseline WHERE rule_id = ? AND fingerprint = ?", (rule_id, fingerprint)
        ).fetchone()
        return row is not None

    def baseline_entries(self) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM baseline ORDER BY rule_id, fingerprint").fetchall()

    def remove_baseline(self, rule_id: str, fingerprint: str) -> None:
        self.conn.execute("DELETE FROM baseline WHERE rule_id = ? AND fingerprint = ?", (rule_id, fingerprint))
        self.conn.commit()


def open_severities(rows: Iterable[FindingRow]) -> list[str]:
    return [row.severity for row in rows]
