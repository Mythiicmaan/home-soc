"""Where events come from: the live PowerShell collector, or fixture JSON files.

The live collector runs homesoc/collect.ps1 once per scan (one PowerShell
process, unelevated, -ExecutionPolicy Bypass for that process only). The
fixture collector replaces it for tests, smoke tests and demos, so the build
never reads this PC's real logs.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Protocol

from homesoc.events import Event, event_from_dict

log = logging.getLogger(__name__)

LOG_STATES = ("readable", "unreadable", "disabled", "missing", "error")
# Logs no MVP rule reads but whose status the Health tab still shows.
EXTRA_LOGS = ("Application",)
SCRIPT = Path(__file__).with_name("collect.ps1")


@dataclass
class LogResult:
    log: str
    state: str = "readable"
    error: str = ""
    events: list[Event] = field(default_factory=list)


@dataclass
class CollectResult:
    logs: dict[str, LogResult]
    error: str = ""
    bad_events: int = 0

    @property
    def events(self) -> list[Event]:
        return [event for result in self.logs.values() for event in result.events]

    def states(self) -> dict[str, str]:
        return {name.lower(): result.state for name, result in self.logs.items()}


class Collector(Protocol):
    name: str

    def collect(self, queries: dict[str, set[int]], since: datetime, now: datetime) -> CollectResult: ...


def _find_log(queries: dict[str, set[int]], name: str) -> str | None:
    lowered = name.lower()
    for log_name in queries:
        if log_name.lower() == lowered:
            return log_name
    return None


class FixtureCollector:
    """Reads events from *.json files in a folder.

    Each file holds a list of events (or {"events": [...]}). Times may be ISO
    8601 or relative, like "now-2h". An optional _logstate.json maps log names
    to a state ("unreadable", "disabled", ...) to simulate missing access.
    """

    name = "fixtures"

    def __init__(self, directory: Path | str):
        self.directory = Path(directory)
        if not self.directory.is_dir():
            raise FileNotFoundError(f"Fixture folder not found: {self.directory}")

    def _log_states(self) -> dict[str, dict[str, str]]:
        path = self.directory / "_logstate.json"
        if not path.exists():
            return {}
        raw = json.loads(path.read_text(encoding="utf-8"))
        out = {}
        for name, value in raw.items():
            if isinstance(value, str):
                value = {"state": value}
            out[name.lower()] = {"state": value.get("state", "readable"), "error": value.get("error", "")}
        return out

    def collect(self, queries: dict[str, set[int]], since: datetime, now: datetime) -> CollectResult:
        states = self._log_states()
        logs = {}
        for name in queries:
            info = states.get(name.lower(), {"state": "readable", "error": ""})
            logs[name] = LogResult(log=name, state=info["state"], error=info["error"])
        bad = 0
        for file in sorted(self.directory.glob("*.json")):
            if file.name.startswith("_"):
                continue
            doc = json.loads(file.read_text(encoding="utf-8"))
            raw_events = doc.get("events", []) if isinstance(doc, dict) else doc
            for raw in raw_events:
                try:
                    event = event_from_dict(raw, now=now)
                except (ValueError, TypeError) as exc:
                    bad += 1
                    log.warning("Skipping bad fixture event in %s: %s", file.name, exc)
                    continue
                target = _find_log(queries, event.log)
                if target is None or logs[target].state != "readable":
                    continue
                if event.event_id not in queries[target]:
                    continue
                if not (since <= event.time <= now):
                    continue
                logs[target].events.append(event)
        return CollectResult(logs=logs, bad_events=bad)


def powershell_exe() -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


class PowerShellCollector:
    """Runs collect.ps1 with Get-WinEvent. Tests replace `runner`."""

    name = "live"

    def __init__(self, timeout: int = 600, runner: Callable[..., Any] = subprocess.run):
        self.timeout = timeout
        self.runner = runner

    def command(self) -> list[str]:
        return [
            powershell_exe(),
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(SCRIPT),
        ]

    def collect(self, queries: dict[str, set[int]], since: datetime, now: datetime) -> CollectResult:
        request = {
            "since_ms": int(since.timestamp() * 1000),
            "logs": [{"name": name, "ids": sorted(ids)} for name, ids in queries.items()],
        }
        env = dict(os.environ, HOMESOC_REQUEST=json.dumps(request))
        kwargs: dict[str, Any] = {
            "capture_output": True,
            "env": env,
            "timeout": self.timeout,
            "stdin": subprocess.DEVNULL,
        }
        if hasattr(subprocess, "CREATE_NO_WINDOW"):
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        try:
            proc = self.runner(self.command(), **kwargs)
        except subprocess.TimeoutExpired:
            return self._failed(queries, f"PowerShell collector timed out after {self.timeout} seconds")
        except OSError as exc:
            return self._failed(queries, f"Could not start PowerShell: {exc}")
        stdout = proc.stdout.decode("utf-8", errors="replace") if isinstance(proc.stdout, bytes) else (proc.stdout or "")
        stderr = proc.stderr.decode("utf-8", errors="replace") if isinstance(proc.stderr, bytes) else (proc.stderr or "")
        if proc.returncode != 0 or not stdout.strip():
            first = next((line.strip() for line in stderr.splitlines() if line.strip()), "no output")
            return self._failed(queries, f"PowerShell collector failed (exit {proc.returncode}): {first}")
        try:
            return self.parse_output(stdout, queries, now)
        except (ValueError, TypeError, AttributeError) as exc:
            return self._failed(queries, f"Could not read collector output: {exc}")

    @staticmethod
    def _failed(queries: dict[str, set[int]], message: str) -> CollectResult:
        log.error(message)
        logs = {name: LogResult(log=name, state="error", error=message) for name in queries}
        return CollectResult(logs=logs, error=message)

    @staticmethod
    def parse_output(text: str, queries: dict[str, set[int]], now: datetime) -> CollectResult:
        doc = json.loads(text.lstrip("\ufeff"))
        entries = doc.get("logs") or []
        if isinstance(entries, dict):
            entries = [entries]
        logs = {name: LogResult(log=name, state="error", error="No result from collector") for name in queries}
        bad = 0
        for entry in entries:
            target = _find_log(queries, str(entry.get("name", "")))
            if target is None:
                continue
            state = str(entry.get("state") or "error")
            result = LogResult(log=target, state=state if state in LOG_STATES else "error", error=str(entry.get("error") or ""))
            raw_events = entry.get("events") or []
            if isinstance(raw_events, dict):
                raw_events = [raw_events]
            for raw in raw_events:
                try:
                    result.events.append(event_from_dict(raw, now=now))
                except (ValueError, TypeError, SyntaxError) as exc:
                    bad += 1
                    log.warning("Skipping unreadable event: %s", exc)
            logs[target] = result
        return CollectResult(logs=logs, bad_events=bad)
