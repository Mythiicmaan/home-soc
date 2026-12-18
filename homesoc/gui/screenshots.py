"""Capture README screenshots from a demo run with fake events.

    python -m homesoc.gui.screenshots [--out docs/screenshots] [--set all|demo|coverage]

Uses a fresh temp data folder (never the real one), runs a fixture scan,
checks the status it shows, and grabs only the app window for each tab.
Review every image before committing it.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from homesoc import paths

SHOTS = [
    ("overview-dark", "dark", "New findings"),
    ("rules", "dark", "Rules"),
    ("health", "dark", "Health"),
    ("reports", "dark", "Reports"),
    ("overview-light", "light", "New findings"),
]
COVERAGE_SHOTS = [
    ("coverage-overview", "dark", "New findings"),
    ("coverage-health", "dark", "Health"),
]


def _settle(app, seconds: float = 0.6) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        app.update()
        time.sleep(0.02)


class CaptureError(RuntimeError):
    """The screen gave back a blank image (locked, asleep or covered)."""


def _grab(app, path: Path, attempts: int = 3) -> None:
    from PIL import ImageGrab, ImageStat

    for _ in range(attempts):
        app.deiconify()
        app.lift()
        app.attributes("-topmost", True)
        _settle(app, 0.5)
        x, y = app.winfo_rootx(), app.winfo_rooty()
        w, h = app.winfo_width(), app.winfo_height()
        image = ImageGrab.grab(bbox=(x, y, x + w, y + h), all_screens=True)
        if max(ImageStat.Stat(image.convert("L")).extrema[0]) > 16:
            image.save(path)
            return
        _settle(app, 2.0)
    raise CaptureError(f"Screen capture for {path.name} was blank. Is the screen locked or asleep?")


def capture(out_dir: Path, fixtures: Path, shots=SHOTS, expect: str | None = None) -> list[Path]:
    home = Path(tempfile.mkdtemp(prefix="homesoc-shots-"))
    previous = os.environ.get(paths.ENV_HOME)
    os.environ[paths.ENV_HOME] = str(home)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    app = None
    try:
        from homesoc import config
        from homesoc.gui.app import HomeSOCApp

        cfg = config.load_config()
        cfg["ui"]["theme"] = shots[0][1]
        config.save_config(cfg)
        app = HomeSOCApp(fixtures=fixtures)
        app.geometry("1280x900+40+40")
        # Ignore mouse and keyboard while capturing, so a stray click can't change the demo.
        app.attributes("-disabled", True)
        _settle(app)
        app.start_scan()
        deadline = time.monotonic() + 60
        while app.scanning and time.monotonic() < deadline:
            app.update()
            time.sleep(0.03)
        if app.scanning:
            raise CaptureError("The demo scan did not finish within 60 seconds.")
        if expect is not None and app.status_text != expect:
            raise CaptureError(f"Expected the status {expect!r} but the app shows {app.status_text!r}.")
        for name, theme, tab in shots:
            if app.mode != theme:
                app.set_theme(theme)
            app.tabs.set(tab)
            _settle(app)
            path = out_dir / f"{name}.png"
            _grab(app, path)
            written.append(path)
    finally:
        if app is not None:
            app.close()
        if previous is None:
            os.environ.pop(paths.ENV_HOME, None)
        else:
            os.environ[paths.ENV_HOME] = previous
        shutil.rmtree(home, ignore_errors=True)
    return written


FIXTURES = paths.repo_root() / "tests" / "fixtures"
SETS = {
    # name: (fixture folder, shots, status the app must show before capturing)
    "demo": (FIXTURES / "demo", SHOTS, "Action needed"),
    "coverage": (FIXTURES / "blind", COVERAGE_SHOTS, "All clear · 2 of 6 rules active"),
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default=str(paths.repo_root() / "docs" / "screenshots"))
    parser.add_argument("--set", choices=["all", *SETS], default="all",
                        help="demo: four fake findings; coverage: Windows hides some logs")
    args = parser.parse_args(argv)
    if args.set == "all":
        # One process per set: a fresh Tk interpreter each time keeps the captures independent.
        for name in SETS:
            subprocess.run([sys.executable, "-m", "homesoc.gui.screenshots", "--out", args.out, "--set", name],
                           check=True, timeout=300)
        return 0
    fixtures, shots, expect = SETS[args.set]
    for path in capture(Path(args.out), fixtures, shots=shots, expect=expect):
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
