"""Stretch: the tray icon. A fake icon class stands in for pystray.Icon, so no
real tray icon is ever shown and no thread is left running."""

from __future__ import annotations

import threading
import time

import pystray
import pytest

from homesoc.collectors import FixtureCollector
from homesoc.gui.tray import MENU_LABELS, TOOLTIP_MAX, Tray, tooltip
from homesoc.icon import STATUS_COLORS, status_icon
from homesoc.scan import run_scan


class FakeIcon:
    instances: list["FakeIcon"] = []

    def __init__(self, name, icon=None, title=None, menu=None):
        self.name, self.icon, self.title, self.menu = name, icon, title, menu
        self.stopped = threading.Event()
        self.ran = False
        FakeIcon.instances.append(self)

    def run(self):
        self.ran = True
        self.stopped.wait(10)

    def stop(self):
        self.stopped.set()


class FakeApp:
    def __init__(self):
        self.calls = []

    def call_soon(self, fn):
        self.calls.append(fn)

    def show_window(self):
        pass

    def start_scan(self):
        pass

    def close(self):
        pass


def real_items(menu):
    return [item for item in menu.items if item.text != pystray.Menu.SEPARATOR.text]


def test_status_colors_are_distinct_and_drawn():
    tops = [colors[0] for colors in STATUS_COLORS.values()]
    assert len(set(tops)) == len(tops)
    # Sample inside the shield, above the check mark.
    red = status_icon("action").getpixel((32, 12))
    green = status_icon("clear").getpixel((32, 12))
    assert red[0] > red[1] and green[1] > green[0]


def test_tooltip_is_short_enough_for_windows():
    assert tooltip("All clear") == "HomeSOC: All clear"
    long = tooltip("All clear · 2 of 6 rules active" + " and some more words" * 5)
    assert len(long) <= TOOLTIP_MAX and long.endswith("...")


def test_menu_wiring_hands_work_to_tk():
    app = FakeApp()
    tray = Tray(app, icon_factory=FakeIcon)
    items = real_items(tray.menu)
    assert [item.text for item in items] == list(MENU_LABELS)
    assert items[0].default  # left-click on the icon opens the window
    for item in items:
        item(tray.icon)  # what pystray does on a click, from its own thread
    assert app.calls == [app.show_window, app.start_scan, app.close]


def test_update_redraws_only_on_change():
    tray = Tray(FakeApp(), icon_factory=FakeIcon)
    first = tray.icon.icon
    tray.update("none", "starting")
    assert tray.icon.icon is first
    tray.update("action", "Action needed")
    assert tray.icon.icon is not first
    assert tray.icon.title == "HomeSOC: Action needed"
    assert tray.level == "action"


def test_tray_thread_starts_and_stops():
    tray = Tray(FakeApp(), icon_factory=FakeIcon)
    tray.start()
    tray.stop()
    tray.thread.join(5)
    assert not tray.thread.is_alive()


@pytest.fixture
def make_app():
    from homesoc.gui.app import HomeSOCApp

    created = []

    def factory(**kwargs):
        app = HomeSOCApp(withdrawn=True, **kwargs)
        created.append(app)
        app.update()
        return app

    yield factory
    for app in created:
        try:
            app.close()
        except Exception:
            pass


def wait_for_scan(app, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while app.scanning and time.monotonic() < deadline:
        app.update()
        time.sleep(0.03)
    app.update()
    assert not app.scanning


def test_app_tray_follows_status_and_stops_on_close(make_app, fixtures_dir):
    app = make_app(fixtures=fixtures_dir / "demo", tray=True, tray_factory=FakeIcon)
    icon = app.tray.icon
    assert icon.title == "HomeSOC: No scans yet"
    app.start_scan()
    wait_for_scan(app)
    assert app.tray.level == "action"
    assert icon.title == "HomeSOC: Action needed"
    thread = app.tray.thread
    app.close()
    thread.join(5)
    assert icon.stopped.is_set() and not thread.is_alive()


def test_app_runs_without_tray_if_it_fails(make_app, fixtures_dir):
    def broken(*args, **kwargs):
        raise OSError("no tray here")

    app = make_app(fixtures=fixtures_dir / "clean", tray=True, tray_factory=broken)
    assert app.tray is None
    assert app.status_text == "No scans yet"


def test_app_picks_up_a_scan_from_the_scheduled_task(make_app, fixtures_dir):
    app = make_app(fixtures=fixtures_dir / "demo")
    assert app.status_text == "No scans yet"
    # Another process (the scheduled task) finishes a scan in the same data folder.
    run_scan(kind="cli", collector=FixtureCollector(fixtures_dir / "demo"), send_email=False)
    app.after_cancel(app._watch_id)
    app._watch()
    assert app.status_text == "Action needed"
