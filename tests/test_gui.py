"""M5: GUI smoke test and icon test.

The window is built withdrawn (never shown), scans read fixture events only,
and every window is destroyed before the test ends.
"""

from __future__ import annotations

import time

import pytest
from PIL import Image

from homesoc import config
from homesoc.icon import ICO_SIZES, status_icon, write_icon


def wait_for_scan(app, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while app.scanning and time.monotonic() < deadline:
        app.update()
        time.sleep(0.03)
    app.update()
    assert not app.scanning, "scan did not finish in time"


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


def test_gui_smoke_fixture_scan(make_app, fixtures_dir):
    app = make_app(fixtures=fixtures_dir / "demo")
    assert app.state() == "withdrawn"
    assert app.status_text == "No scans yet"

    app.start_scan()
    assert app.scan_button.cget("state") == "disabled"  # running state shown
    wait_for_scan(app)

    assert app.status_text == "Action needed"
    assert len(app.finding_rows) == 4
    assert app.stat_values["Rules active"].cget("text") == "6 of 6"
    assert app.scan_button.cget("state") == "normal"
    assert len(app.rules_tree.get_children()) == 6
    assert app.reports_tree.get_children()


def test_gui_baseline_and_dismiss(make_app, fixtures_dir):
    app = make_app(fixtures=fixtures_dir / "demo")
    app.start_scan()
    wait_for_scan(app)
    high = [row for row in app.finding_rows]
    # Clear everything: baseline the first, dismiss the rest.
    app.baseline_finding(high[0]["id"])
    for row in list(app.finding_rows):
        app.dismiss_finding(row["id"])
    app.update()
    assert app.status_text == "All clear"
    assert app.finding_rows == []


def test_gui_shows_coverage_when_blind(make_app, fixtures_dir):
    app = make_app(fixtures=fixtures_dir / "blind")
    app.start_scan()
    wait_for_scan(app)
    assert app.status_text == "All clear · 2 of 6 rules active"
    assert "Security log is not readable" in app.note_label.cget("text")
    assert len(app.blind_tree.get_children()) == 4


def test_gui_theme_and_settings_persist(make_app, fixtures_dir):
    app = make_app(fixtures=fixtures_dir / "clean")
    app.set_theme("light")
    app.email_enabled.set(False)
    app.recipient_entry.insert(0, "me@example.com")
    app.save_settings()
    saved = config.load_config()
    assert saved["ui"]["theme"] == "light"
    assert saved["email"]["enabled"] is False
    assert saved["email"]["recipient"] == "me@example.com"

    app.recipient_entry.delete(0, "end")
    app.recipient_entry.insert(0, "not an address")
    app.save_settings()
    assert "doesn't look like" in app.settings_message.cget("text")


def test_icon_has_all_sizes(tmp_path):
    out = write_icon(tmp_path / "homesoc.ico")
    with Image.open(out) as ico:
        assert set(ico.info["sizes"]) == set(ICO_SIZES)
    assert out.with_suffix(".png").exists()
    assert status_icon("action").size == (64, 64)
