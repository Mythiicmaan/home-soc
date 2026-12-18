"""Optional tray icon: the shield in the current status color.

pystray's run() blocks, so it runs on a daemon thread. pystray supports that
on Windows (DECISIONS F5). Menu clicks never touch Tk: they hand the work to
the app with app.call_soon(), and the Tk main loop runs it.
"""

from __future__ import annotations

import threading
from typing import Any, Callable

from homesoc import APP_NAME
from homesoc.icon import status_icon

TOOLTIP_MAX = 63  # Windows cuts tray tooltips off around here
MENU_LABELS = ("Open HomeSOC", "Run scan now", "Quit")


def tooltip(text: str) -> str:
    full = f"{APP_NAME}: {text}"
    return full if len(full) <= TOOLTIP_MAX else full[: TOOLTIP_MAX - 3] + "..."


class Tray:
    """Owns one pystray icon. `icon_factory` is injectable so tests never show one."""

    def __init__(self, app: Any, icon_factory: Callable[..., Any] | None = None):
        import pystray

        self.app = app
        self.level = "none"
        self.text = "starting"
        self._pystray = pystray
        factory = icon_factory or pystray.Icon
        self.menu = self.build_menu()
        self.icon = factory("homesoc", status_icon(self.level), tooltip(self.text), self.menu)
        self.thread: threading.Thread | None = None

    def build_menu(self):
        pystray = self._pystray
        open_label, scan_label, quit_label = MENU_LABELS
        return pystray.Menu(
            pystray.MenuItem(open_label, self._on_open, default=True),
            pystray.MenuItem(scan_label, self._on_scan),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(quit_label, self._on_quit),
        )

    # Menu actions run on the tray thread: hand everything to Tk.
    def _on_open(self, icon, item) -> None:
        self.app.call_soon(self.app.show_window)

    def _on_scan(self, icon, item) -> None:
        self.app.call_soon(self.app.start_scan)

    def _on_quit(self, icon, item) -> None:
        self.app.call_soon(self.app.close)

    def start(self) -> None:
        self.thread = threading.Thread(target=self.icon.run, name="homesoc-tray", daemon=True)
        self.thread.start()

    def update(self, level: str, text: str) -> None:
        if level != self.level:
            self.icon.icon = status_icon(level)
            self.level = level
        if text != self.text:
            self.icon.title = tooltip(text)
            self.text = text

    def stop(self) -> None:
        try:
            self.icon.stop()
        except Exception:
            pass
