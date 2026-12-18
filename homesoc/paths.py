"""Where HomeSOC keeps things.

Nothing here hardcodes a user name or profile path: the data folder is
%LOCALAPPDATA%\\HomeSOC, resolved at runtime, unless HOMESOC_HOME overrides it
(tests, demos and screenshots use a temp folder that way).
"""

from __future__ import annotations

import os
from pathlib import Path

from homesoc import APP_NAME

ENV_HOME = "HOMESOC_HOME"


def data_dir() -> Path:
    override = os.environ.get(ENV_HOME)
    if override:
        return Path(override)
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        raise RuntimeError("LOCALAPPDATA is not set. Set HOMESOC_HOME to choose a data folder.")
    return Path(local) / APP_NAME


def db_path() -> Path:
    return data_dir() / "homesoc.db"


def config_path() -> Path:
    return data_dir() / "config.toml"


def reports_dir() -> Path:
    return data_dir() / "reports"


def logs_dir() -> Path:
    return data_dir() / "logs"


def lock_path() -> Path:
    return data_dir() / "scan.lock"


def ensure_dirs() -> Path:
    base = data_dir()
    for folder in (base, reports_dir(), logs_dir()):
        folder.mkdir(parents=True, exist_ok=True)
    return base


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def rules_dir() -> Path:
    return repo_root() / "rules"


def assets_dir() -> Path:
    return repo_root() / "assets"


def icon_path() -> Path:
    return assets_dir() / "homesoc.ico"


# Environment variables whose values are swapped back in for display, longest
# match first, so the UI, reports and screenshots never show a real user name.
_DISPLAY_VARS = ("TEMP", "LOCALAPPDATA", "APPDATA", "USERPROFILE")


def display_path(path: os.PathLike | str) -> str:
    """Return the path with a known profile prefix replaced by %VAR%."""
    text = str(path)
    candidates = []
    for var in _DISPLAY_VARS:
        value = os.environ.get(var)
        if value:
            candidates.append((len(value), var, value.rstrip("\\/")))
    for _, var, value in sorted(candidates, reverse=True):
        if text.lower().startswith(value.lower()):
            rest = text[len(value):]
            if rest == "" or rest[0] in "\\/":
                return f"%{var}%{rest}"
    return text
