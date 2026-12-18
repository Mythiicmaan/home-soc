"""One shared single-instance lock so two scans never overlap.

Two layers: a threading lock for scans inside one process (the app's worker
thread), and an OS file lock on %LOCALAPPDATA%\\HomeSOC\\scan.lock for scans in
different processes (the app and the scheduled task). Windows releases the
file lock automatically if a process dies, so a crash never leaves it stuck.
"""

from __future__ import annotations

import threading
from pathlib import Path

from homesoc import paths

try:
    import msvcrt
except ImportError:  # pragma: no cover - non-Windows fallback
    msvcrt = None
    import fcntl

_thread_lock = threading.Lock()


class ScanBusy(RuntimeError):
    """Another scan holds the lock."""


class ScanLock:
    def __init__(self, path: Path | None = None):
        self.path = path or paths.lock_path()
        self._fh = None

    def __enter__(self) -> "ScanLock":
        if not _thread_lock.acquire(blocking=False):
            raise ScanBusy("A scan is already running in this app.")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fh = open(self.path, "a+b")
            try:
                fh.seek(0)
                if msvcrt:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:  # pragma: no cover
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                fh.close()
                raise ScanBusy("A scan is already running (probably the scheduled task).") from None
            self._fh = fh
            return self
        except BaseException:
            _thread_lock.release()
            raise

    def __exit__(self, *exc) -> None:
        try:
            if self._fh is not None:
                try:
                    self._fh.seek(0)
                    if msvcrt:
                        msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:  # pragma: no cover
                        fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
                finally:
                    self._fh.close()
                    self._fh = None
        finally:
            _thread_lock.release()
