"""Shared test setup.

Every test runs with HOMESOC_HOME pointed at its own temp folder, so no test
can touch the real %LOCALAPPDATA%\\HomeSOC. Nothing here reads live event logs.
"""

from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    home = tmp_path / "homesoc-home"
    home.mkdir()
    monkeypatch.setenv("HOMESOC_HOME", str(home))
    return home


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES
