"""M3: CLI smoke tests. Each runs `python -m homesoc` in a subprocess with a timeout.

They always pass --fixtures, so the live PowerShell collector never runs.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TIMEOUT = 60


def run_cli(home: Path, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "HOMESOC_HOME": str(home)}
    return subprocess.run(
        [sys.executable, "-m", "homesoc", *args],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=TIMEOUT,
    )


def test_cli_scan_with_fixtures(isolated_home, fixtures_dir):
    proc = run_cli(isolated_home, "scan", "--fixtures", str(fixtures_dir / "demo"), "--no-email")
    assert proc.returncode == 0, proc.stderr
    assert "Status: Action needed" in proc.stdout
    assert "4 new findings" in proc.stdout
    assert "T1204.002" in proc.stdout
    assert list((isolated_home / "reports").glob("scan-*.md"))
    assert (isolated_home / "logs" / "homesoc.log").exists()


def test_cli_status_after_scan(isolated_home, fixtures_dir):
    run_cli(isolated_home, "scan", "--fixtures", str(fixtures_dir / "clean"), "--no-email")
    proc = run_cli(isolated_home, "status")
    assert proc.returncode == 0, proc.stderr
    assert "Status: All clear" in proc.stdout
    assert "Next scheduled scan:" in proc.stdout


def test_cli_baseline_then_scan_is_clear(isolated_home, fixtures_dir):
    proc = run_cli(isolated_home, "baseline", "--fixtures", str(fixtures_dir / "demo"))
    assert proc.returncode == 0, proc.stderr
    assert "added 4 known-good" in proc.stdout
    proc = run_cli(isolated_home, "status")
    assert "Status: All clear" in proc.stdout


def test_cli_scheduled_runs_once_per_day(isolated_home, fixtures_dir):
    first = run_cli(isolated_home, "scan", "--scheduled", "--fixtures", str(fixtures_dir / "clean"))
    assert first.returncode == 0, first.stderr
    assert "Status:" in first.stdout
    second = run_cli(isolated_home, "scan", "--scheduled", "--fixtures", str(fixtures_dir / "clean"))
    assert second.returncode == 0
    assert "Not due" in second.stdout


def test_cli_rejects_bad_duration(isolated_home, fixtures_dir):
    proc = run_cli(isolated_home, "scan", "--since", "soon", "--fixtures", str(fixtures_dir / "clean"))
    assert proc.returncode == 1
    assert "Not a duration" in proc.stdout


def test_cli_init_creates_config(isolated_home):
    proc = run_cli(isolated_home, "init")
    assert proc.returncode == 0, proc.stderr
    assert (isolated_home / "config.toml").exists()
