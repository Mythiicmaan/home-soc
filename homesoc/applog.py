"""Logging to %LOCALAPPDATA%\\HomeSOC\\logs\\homesoc.log (rotating). Never logs secrets."""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

from homesoc import paths

_file_handler: RotatingFileHandler | None = None
_file_path: Path | None = None
_console: logging.Handler | None = None


def setup_logging(verbose: bool = False) -> None:
    """Log to the data folder. Safe to call again (it re-targets if the folder changed)."""
    global _file_handler, _file_path, _console
    paths.ensure_dirs()
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    target = paths.logs_dir() / "homesoc.log"
    if _file_path != target:
        if _file_handler is not None:
            root.removeHandler(_file_handler)
            _file_handler.close()
        _file_handler = RotatingFileHandler(target, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        _file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(_file_handler)
        _file_path = target
    # pythonw (the scheduled task and the app) has no console: sys.stderr is None there.
    if verbose and _console is None and sys.stderr is not None:
        _console = logging.StreamHandler(sys.stderr)
        _console.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
        root.addHandler(_console)


def close_logging() -> None:
    global _file_handler, _file_path
    if _file_handler is not None:
        logging.getLogger().removeHandler(_file_handler)
        _file_handler.close()
    _file_handler = None
    _file_path = None
