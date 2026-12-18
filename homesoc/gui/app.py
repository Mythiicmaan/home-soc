"""The HomeSOC desktop app.

Tk stays on the main thread. A scan runs on a worker thread under the shared
scan lock and reports back through a queue that the main loop polls with
after(), so the window never freezes.
"""

from __future__ import annotations

import logging
import os
import queue
import subprocess
import tempfile
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import ttk
from typing import Callable

import customtkinter as ctk

from homesoc import APP_NAME, AUTHOR, TASK_NAME, __version__, config, paths
from homesoc.collectors import FixtureCollector, PowerShellCollector
from homesoc.gui import theme as T
from homesoc.icon import draw_shield, ensure_icon
from homesoc.lock import ScanBusy
from homesoc.report import list_reports
from homesoc.rules import load_rules, technique_url
from homesoc.scan import Snapshot, run_scan, snapshot
from homesoc.status import COVERAGE_LABELS, fix_hint
from homesoc.store import Store
from homesoc.timeutil import local_text, utcnow

log = logging.getLogger(__name__)

TABS = ("New findings", "History", "Rules", "Reports", "Health", "Settings")
DEMO_HOME = "HomeSOC-demo"
WATCH_MS = 60_000  # look for scans finished elsewhere (the scheduled task) once a minute


def check_task() -> str:
    """Is the scheduled task registered? Read-only query, no elevation."""
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "schtasks.exe")
    kwargs = {"capture_output": True, "timeout": 15, "stdin": subprocess.DEVNULL}
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        proc = subprocess.run([exe, "/Query", "/TN", TASK_NAME], **kwargs)
    except (OSError, subprocess.TimeoutExpired):
        return "could not check"
    return "installed" if proc.returncode == 0 else "not installed (run install.ps1)"


def check_keyring(cfg: dict) -> str:
    """Does the Credential Manager entry exist? Never returns or shows the secret."""
    email = cfg["email"]
    sender = str(email.get("sender") or "").strip()
    if not sender:
        return "sender not set (Settings)"
    try:
        import keyring

        found = keyring.get_password(str(email.get("keyring_service")), sender) is not None
    except Exception as exc:
        return f"could not read ({type(exc).__name__})"
    return "found" if found else f"missing (service '{email.get('keyring_service')}')"


class HomeSOCApp(ctk.CTk):
    def __init__(self, fixtures: Path | None = None, withdrawn: bool = False, tray: bool = False,
                 tray_factory: Callable[..., object] | None = None):
        self.cfg = config.load_config()
        self.mode = self.cfg["ui"]["theme"]
        ctk.set_appearance_mode(self.mode)
        ctk.set_default_color_theme("blue")
        super().__init__(fg_color=T.BG)
        if withdrawn:
            self.withdraw()
        self.fixtures = fixtures
        self.demo = fixtures is not None
        self.rules = load_rules()
        self.events: queue.Queue = queue.Queue()
        self.scanning = False
        self.scan_thread: threading.Thread | None = None
        self.finding_rows: list[dict] = []
        self.health_info: dict[str, str] = {}
        self.snap: Snapshot | None = None
        self._trees: list[ttk.Treeview] = []
        self._poll_id: str | None = None
        self._watch_id: str | None = None
        self._closing = False
        self._seen_scan: tuple | None = None
        self.tray = None

        self.title(APP_NAME + (" (demo: fake events)" if self.demo else ""))
        self.geometry("1200x820")
        self.minsize(1000, 680)
        icon = ensure_icon()
        if icon:
            try:
                self.iconbitmap(default=str(icon))
            except tk.TclError:
                pass
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._fonts()
        self._build_header()
        self._build_hero()
        self._build_tabs()
        self._style_trees()
        self.refresh()
        self._poll_id = self.after(150, self._poll)
        self._watch_id = self.after(WATCH_MS, self._watch)
        self._start_health_checks()
        if tray:
            self._start_tray(tray_factory)

    def _start_tray(self, factory: Callable[..., object] | None) -> None:
        try:
            from homesoc.gui.tray import Tray

            self.tray = Tray(self, factory)
            if self.snap is not None:
                self.tray.update(self.snap.level, self.snap.text)
            self.tray.start()
        except Exception:
            log.exception("Tray icon unavailable; continuing without it")
            self.tray = None

    # Layout ------------------------------------------------------------------

    def _fonts(self) -> None:
        f = T.FONT_FAMILY
        self.f_title = ctk.CTkFont(family=f, size=24, weight="bold")
        self.f_sub = ctk.CTkFont(family=f, size=13)
        self.f_status = ctk.CTkFont(family=f, size=28, weight="bold")
        self.f_label = ctk.CTkFont(family=f, size=11)
        self.f_value = ctk.CTkFont(family=f, size=15, weight="bold")
        self.f_body = ctk.CTkFont(family=f, size=13)
        self.f_bold = ctk.CTkFont(family=f, size=13, weight="bold")
        self.f_small = ctk.CTkFont(family=f, size=12)
        self.f_chip = ctk.CTkFont(family=f, size=11, weight="bold")
        self.f_link = ctk.CTkFont(family=f, size=13, weight="bold", underline=True)
        self.f_mono = ctk.CTkFont(family=T.MONO_FAMILY, size=12)
        self.f_tab = ctk.CTkFont(family=f, size=13, weight="bold")

    def _build_header(self) -> None:
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", padx=24, pady=(18, 6))
        bar.grid_columnconfigure(1, weight=1)
        shield = draw_shield(128)
        self._logo = ctk.CTkImage(light_image=shield, dark_image=shield, size=(44, 44))
        ctk.CTkLabel(bar, image=self._logo, text="").grid(row=0, column=0, rowspan=2, padx=(0, 12))
        ctk.CTkLabel(bar, text=APP_NAME, font=self.f_title, text_color=T.TEXT).grid(row=0, column=1, sticky="sw")
        ctk.CTkLabel(bar, text=f"by {AUTHOR}", font=self.f_sub, text_color=T.MUTED).grid(row=1, column=1, sticky="nw")

        right = ctk.CTkFrame(bar, fg_color="transparent")
        right.grid(row=0, column=2, rowspan=2, sticky="e")
        if self.demo:
            ctk.CTkLabel(
                right, text="  DEMO · fake events  ", font=self.f_chip, fg_color=T.WARN_BG,
                text_color=T.WARN_TEXT, corner_radius=8, height=26,
            ).pack(side="left", padx=(0, 12))
        self.header_theme = self._segmented(right, ["Dark", "Light"], lambda v: self.set_theme(v.lower()))
        self.header_theme.set(self.mode.title())
        self.header_theme.pack(side="left")

    def _build_hero(self) -> None:
        card = ctk.CTkFrame(self, fg_color=T.CARD, corner_radius=16, border_width=1, border_color=T.BORDER)
        card.grid(row=1, column=0, sticky="ew", padx=24, pady=6)
        card.grid_columnconfigure(1, weight=1)
        self.hero = card

        self.status_bar = ctk.CTkFrame(card, width=8, corner_radius=4, fg_color=T.STATUS["none"])
        self.status_bar.grid(row=0, column=0, rowspan=3, sticky="ns", padx=(18, 0), pady=18)

        head = ctk.CTkFrame(card, fg_color="transparent")
        head.grid(row=0, column=1, sticky="ew", padx=20, pady=(16, 0))
        self.status_label = ctk.CTkLabel(head, text="", font=self.f_status, anchor="w")
        self.status_label.pack(anchor="w")
        self.status_detail = ctk.CTkLabel(head, text="", font=self.f_body, text_color=T.MUTED, anchor="w", justify="left")
        self.status_detail.pack(anchor="w")

        stats = ctk.CTkFrame(card, fg_color="transparent")
        stats.grid(row=1, column=1, sticky="ew", padx=20, pady=(12, 0))
        self.stat_values: dict[str, ctk.CTkLabel] = {}
        keys = ("Last scan", "Next scheduled scan", "Events scanned", "Logs covered", "Rules active")
        for i, key in enumerate(keys):
            stats.grid_columnconfigure(i, weight=1, uniform="stats")
            cell = ctk.CTkFrame(stats, fg_color=T.CARD_ALT, corner_radius=10)
            cell.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 8, 0))
            ctk.CTkLabel(cell, text=key.upper(), font=self.f_label, text_color=T.MUTED).pack(anchor="w", padx=12, pady=(8, 0))
            value = ctk.CTkLabel(cell, text="-", font=self.f_value, text_color=T.TEXT)
            value.pack(anchor="w", padx=12, pady=(0, 8))
            self.stat_values[key] = value

        self.note_frame = ctk.CTkFrame(card, fg_color=T.WARN_BG, corner_radius=8)
        self.note_label = ctk.CTkLabel(
            self.note_frame, text="", font=self.f_body, text_color=T.WARN_TEXT, fg_color="transparent",
            anchor="w", justify="left", wraplength=800,
        )
        self.note_label.pack(anchor="w", fill="x", padx=12, pady=6)
        card.grid_rowconfigure(3, minsize=16)

        actions = ctk.CTkFrame(card, fg_color="transparent")
        actions.grid(row=0, column=2, rowspan=2, sticky="ne", padx=20, pady=18)
        self.scan_button = ctk.CTkButton(
            actions, text="Run scan now", command=self.start_scan, height=46, width=190,
            font=self.f_bold, corner_radius=10, fg_color=T.ACCENT, hover_color=T.ACCENT_HOVER,
        )
        self.scan_button.pack()
        self.progress = ctk.CTkProgressBar(actions, mode="indeterminate", width=190, height=6, progress_color=T.ACCENT)
        self.scan_message = ctk.CTkLabel(actions, text="", font=self.f_small, text_color=T.MUTED, wraplength=210, justify="center")
        self.scan_message.pack(pady=(8, 0))

    def _build_tabs(self) -> None:
        self.tabs = ctk.CTkTabview(
            self, fg_color=T.CARD, corner_radius=16, border_width=1, border_color=T.BORDER,
            segmented_button_fg_color=T.SEG_BG, segmented_button_selected_color=T.SEG_SELECTED,
            segmented_button_selected_hover_color=T.SEG_SELECTED_HOVER, segmented_button_unselected_color=T.SEG_BG,
            segmented_button_unselected_hover_color=T.SEG_HOVER, segmented_button_font=self.f_tab,
            text_color=T.TEXT, anchor="w",
        )
        self.tabs.grid(row=2, column=0, sticky="nsew", padx=24, pady=(6, 20))
        for name in TABS:
            self.tabs.add(name)
        self._build_findings_tab(self.tabs.tab("New findings"))
        self._build_history_tab(self.tabs.tab("History"))
        self._build_rules_tab(self.tabs.tab("Rules"))
        self._build_reports_tab(self.tabs.tab("Reports"))
        self._build_health_tab(self.tabs.tab("Health"))
        self._build_settings_tab(self.tabs.tab("Settings"))

    def _tree(self, parent, columns: list[tuple[str, str, int]], height: int | None = None, stretch: str | None = None) -> tuple[ctk.CTkFrame, ttk.Treeview]:
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(0, weight=1)
        scale = ctk.ScalingTracker.get_window_scaling(self)
        options = {"columns": [c[0] for c in columns], "show": "headings", "style": "HomeSOC.Treeview", "selectmode": "browse"}
        if height:
            options["height"] = height
        tree = ttk.Treeview(frame, **options)
        stretch = stretch or columns[-1][0]
        for cid, heading, width in columns:
            tree.heading(cid, text=heading, anchor="w")
            tree.column(cid, width=int(width * scale), minwidth=int(40 * scale), anchor="w", stretch=cid == stretch)
        bar = ctk.CTkScrollbar(frame, command=tree.yview)
        tree.configure(yscrollcommand=bar.set)
        tree.grid(row=0, column=0, sticky="nsew")
        bar.grid(row=0, column=1, sticky="ns")
        self._trees.append(tree)
        return frame, tree

    def _section(self, parent, text: str) -> ctk.CTkLabel:
        return ctk.CTkLabel(parent, text=text, font=self.f_bold, text_color=T.TEXT, anchor="w")

    def _build_findings_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        self.findings_title = ctk.CTkLabel(tab, text="", font=self.f_bold, anchor="w", text_color=T.TEXT)
        self.findings_title.grid(row=0, column=0, sticky="ew", padx=8, pady=(2, 6))
        self.findings_frame = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        self.findings_frame.grid(row=1, column=0, sticky="nsew")
        self.findings_frame.grid_columnconfigure(0, weight=1)

    def _build_history_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        self._section(tab, "Every finding HomeSOC has recorded, newest first.").grid(row=0, column=0, sticky="ew", padx=8, pady=(2, 6))
        frame, self.history_tree = self._tree(tab, [
            ("when", "Last seen", 140), ("rule", "Rule", 250), ("severity", "Severity", 80),
            ("technique", "ATT&CK", 90), ("events", "Events", 60), ("state", "State", 100), ("details", "Details", 400),
        ])
        frame.grid(row=1, column=0, sticky="nsew", padx=4, pady=(0, 4))
        self.history_tree.bind("<Double-1>", lambda e: self._open_technique(self.history_tree, 3))

    def _build_rules_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        self._section(tab, "ATT&CK mapping. Double-click a rule to open its technique on attack.mitre.org.").grid(
            row=0, column=0, sticky="ew", padx=8, pady=(2, 6))
        frame, self.rules_tree = self._tree(tab, [
            ("id", "ID", 80), ("rule", "Rule", 250), ("technique", "ATT&CK", 85), ("name", "Technique", 330),
            ("tactic", "Tactic", 125), ("severity", "Severity", 75), ("coverage", "Coverage", 85), ("hits", "Hits", 50),
        ], stretch="name")
        frame.grid(row=1, column=0, sticky="nsew", padx=4, pady=(0, 4))
        self.rules_tree.bind("<Double-1>", lambda e: self._open_technique(self.rules_tree, 2))

    def _build_reports_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=2)
        tab.grid_columnconfigure(1, weight=5)
        tab.grid_rowconfigure(1, weight=1)
        bar = ctk.CTkFrame(tab, fg_color="transparent")
        bar.grid(row=0, column=0, columnspan=2, sticky="ew", padx=4, pady=(2, 6))
        self._section(bar, "One Markdown report per scan.").pack(side="left", padx=4)
        self._small_button(bar, "Open reports folder", self._open_reports_folder).pack(side="right", padx=4)
        self._small_button(bar, "Open report", self._open_selected_report).pack(side="right", padx=4)
        frame, self.reports_tree = self._tree(tab, [("report", "Report", 260)])
        frame.grid(row=1, column=0, sticky="nsew", padx=(4, 8), pady=(0, 4))
        self.reports_tree.bind("<<TreeviewSelect>>", lambda e: self._preview_report())
        self.report_text = ctk.CTkTextbox(tab, font=self.f_mono, wrap="none", fg_color=T.CARD_ALT, corner_radius=10)
        self.report_text.grid(row=1, column=1, sticky="nsew", padx=(0, 4), pady=(0, 4))
        self._report_paths: dict[str, Path] = {}

    def _build_health_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_columnconfigure(1, weight=0, minsize=340)
        tab.grid_rowconfigure(3, weight=1)
        self._section(tab, "Event logs (last scan)").grid(row=0, column=0, sticky="ew", padx=8, pady=(2, 4))
        frame, self.logs_tree = self._tree(
            tab, [("log", "Log", 340), ("state", "State", 90), ("events", "Events", 60), ("fix", "What to do", 260)], height=5)
        frame.grid(row=1, column=0, sticky="nsew", padx=4)
        self._section(tab, "Rules that can't fully see their logs").grid(row=2, column=0, sticky="ew", padx=8, pady=(12, 4))
        frame, self.blind_tree = self._tree(
            tab, [("rule", "Rule", 250), ("coverage", "Coverage", 85), ("fix", "How to turn it on", 380)], height=4)
        frame.grid(row=3, column=0, sticky="nsew", padx=4, pady=(0, 4))

        checks = ctk.CTkScrollableFrame(tab, fg_color=T.CARD_ALT, corner_radius=12, width=320)
        checks.grid(row=0, column=1, rowspan=4, sticky="nsew", padx=(10, 4), pady=(2, 4))
        checks.grid_columnconfigure(0, weight=1)
        self._section(checks, "Checks").grid(row=0, column=0, sticky="w", padx=8, pady=(4, 0))
        self.check_values: dict[str, ctk.CTkLabel] = {}
        names = ("Email alerts", "Credential Manager entry", f'Scheduled task "{TASK_NAME}"', "Data folder", "Last scan", "Last email", "Version")
        for index, name in enumerate(names):
            ctk.CTkLabel(checks, text=name.upper(), font=self.f_label, text_color=T.MUTED, anchor="w", height=18).grid(
                row=1 + index * 2, column=0, sticky="w", padx=8, pady=(6, 0))
            value = ctk.CTkLabel(checks, text="-", font=self.f_small, text_color=T.TEXT, anchor="w", justify="left", wraplength=290, height=20)
            value.grid(row=2 + index * 2, column=0, sticky="w", padx=8)
            self.check_values[name] = value
        buttons = ctk.CTkFrame(checks, fg_color="transparent")
        buttons.grid(row=2 + len(names) * 2, column=0, sticky="ew", padx=8, pady=(12, 8))
        self._small_button(buttons, "Re-check", self._recheck).pack(side="left")
        self._small_button(buttons, "Open data folder", lambda: self._startfile(paths.data_dir())).pack(side="left", padx=8)

    def _build_settings_tab(self, tab) -> None:
        tab.grid_columnconfigure(1, weight=1)
        email = self.cfg["email"]
        self._section(tab, "Email alerts").grid(row=0, column=0, columnspan=2, sticky="w", padx=8, pady=(4, 8))
        self.email_enabled = tk.BooleanVar(value=bool(email.get("enabled", True)))
        self.email_switch = ctk.CTkSwitch(
            tab, text="Email me when a scan finds something new", variable=self.email_enabled,
            font=self.f_body, progress_color=T.ACCENT,
        )
        self.email_switch.grid(row=1, column=0, columnspan=2, sticky="w", padx=8, pady=4)
        ctk.CTkLabel(tab, text="Sender (Gmail address)", font=self.f_small, text_color=T.MUTED).grid(row=2, column=0, sticky="w", padx=8, pady=6)
        self.sender_entry = ctk.CTkEntry(tab, width=360, placeholder_text="you@example.com", font=self.f_body)
        self.sender_entry.grid(row=2, column=1, sticky="w", pady=6)
        ctk.CTkLabel(tab, text="Recipient", font=self.f_small, text_color=T.MUTED).grid(row=3, column=0, sticky="w", padx=8, pady=6)
        self.recipient_entry = ctk.CTkEntry(tab, width=360, placeholder_text="you@example.com", font=self.f_body)
        self.recipient_entry.grid(row=3, column=1, sticky="w", pady=6)
        if email.get("sender"):
            self.sender_entry.insert(0, email["sender"])
        if email.get("recipient"):
            self.recipient_entry.insert(0, email["recipient"])
        ctk.CTkLabel(
            tab,
            text=(f"The password is read from Windows Credential Manager (service \"{email.get('keyring_service')}\", "
                  "user = the sender address). HomeSOC never stores or shows it. "
                  f"Server: {email.get('smtp_host')}:{email.get('smtp_port')} with STARTTLS."),
            font=self.f_small, text_color=T.MUTED, wraplength=760, justify="left", anchor="w",
        ).grid(row=4, column=0, columnspan=2, sticky="w", padx=8, pady=(2, 14))

        self._section(tab, "Appearance").grid(row=5, column=0, columnspan=2, sticky="w", padx=8, pady=(6, 8))
        self.settings_theme = self._segmented(tab, ["Dark", "Light"], lambda v: self.set_theme(v.lower()))
        self.settings_theme.set(self.mode.title())
        self.settings_theme.grid(row=6, column=0, columnspan=2, sticky="w", padx=8)
        self.tray_enabled = tk.BooleanVar(value=bool(self.cfg["ui"].get("tray", True)))
        ctk.CTkSwitch(
            tab, text="Show a tray icon in the status color while HomeSOC is open (applies next start)",
            variable=self.tray_enabled, font=self.f_body, progress_color=T.ACCENT,
        ).grid(row=7, column=0, columnspan=2, sticky="w", padx=8, pady=(12, 0))

        bar = ctk.CTkFrame(tab, fg_color="transparent")
        bar.grid(row=8, column=0, columnspan=2, sticky="w", padx=8, pady=(22, 4))
        ctk.CTkButton(bar, text="Save settings", command=self.save_settings, font=self.f_bold, fg_color=T.ACCENT,
                      hover_color=T.ACCENT_HOVER, corner_radius=8, height=36).pack(side="left")
        self.settings_message = ctk.CTkLabel(bar, text="", font=self.f_small, text_color=T.MUTED)
        self.settings_message.pack(side="left", padx=12)

    def _segmented(self, parent, values: list[str], command: Callable[[str], None]) -> ctk.CTkSegmentedButton:
        return ctk.CTkSegmentedButton(
            parent, values=values, command=command, font=self.f_small, text_color=T.TEXT,
            fg_color=T.SEG_BG, selected_color=T.SEG_SELECTED, selected_hover_color=T.SEG_SELECTED_HOVER,
            unselected_color=T.SEG_BG, unselected_hover_color=T.SEG_HOVER,
        )

    def _small_button(self, parent, text: str, command: Callable[[], None]) -> ctk.CTkButton:
        return ctk.CTkButton(
            parent, text=text, command=command, height=30, font=self.f_small, corner_radius=8,
            fg_color="transparent", border_width=1, border_color=T.BORDER, text_color=T.TEXT, hover_color=T.CARD_ALT,
        )

    def _style_trees(self) -> None:
        colors = T.TREE[self.mode]
        scale = ctk.ScalingTracker.get_window_scaling(self)
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "HomeSOC.Treeview", background=colors["bg"], fieldbackground=colors["bg"], foreground=colors["fg"],
            rowheight=int(28 * scale), borderwidth=0, relief="flat", font=(T.FONT_FAMILY, 10),
        )
        style.map("HomeSOC.Treeview", background=[("selected", colors["sel"])], foreground=[("selected", colors["fg"])])
        style.configure(
            "HomeSOC.Treeview.Heading", background=colors["head"], foreground=colors["muted"], relief="flat",
            borderwidth=0, font=(T.FONT_FAMILY, 10, "bold"), padding=(6, 4),
        )
        style.map("HomeSOC.Treeview.Heading", background=[("active", colors["head"])])
        style.layout("HomeSOC.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        for tree in self._trees:
            for name, pair in {**T.SEVERITY, **T.COVERAGE}.items():
                tree.tag_configure(name, foreground=T.pick(pair, self.mode))
            tree.tag_configure("muted", foreground=colors["muted"])

    # Data -------------------------------------------------------------------

    def refresh(self) -> None:
        with Store() as store:
            self.snap = snapshot(self.rules, store=store)
            history = store.findings(300)
        self._seen_scan = self._scan_marker(self.snap.last_scan)
        if self.tray is not None:
            self.tray.update(self.snap.level, self.snap.text)
        self._render_hero(self.snap)
        self._render_findings(self.snap)
        self._render_history(history)
        self._render_rules(self.snap)
        self._render_reports()
        self._render_health(self.snap)

    @property
    def status_text(self) -> str:
        return self.status_label.cget("text")

    def _render_hero(self, snap: Snapshot) -> None:
        color = T.STATUS[snap.level]
        self.status_label.configure(text=snap.text, text_color=color)
        self.status_bar.configure(fg_color=color)
        open_rows = snap.open_findings
        if snap.last_scan is None:
            detail = "No scan has run yet. Click Run scan now, or wait for the 06:00 scheduled scan."
        elif open_rows:
            counts = {s: sum(1 for f in open_rows if f.severity == s) for s in ("high", "medium", "low")}
            parts = [f"{n} {s}" for s, n in counts.items() if n]
            detail = f"{len(open_rows)} new finding{'s' if len(open_rows) != 1 else ''} to review: {', '.join(parts)}."
        else:
            detail = "No new findings."
        if snap.last_scan is not None and snap.active < snap.total:
            detail += f" {snap.total - snap.active} rule(s) can't fully see their logs: see the Health tab."
        self.status_detail.configure(text=detail)

        last = snap.last_scan
        readable = sum(1 for state, _e, _n in snap.logs.values() if state == "readable")
        next_text = local_text(snap.next_run)
        if self.health_info.get("task", "").startswith("not installed"):
            next_text += " (task not installed)"
        values = {
            "Last scan": local_text(last.finished_at) if last else "never",
            "Next scheduled scan": next_text,
            "Events scanned": f"{last.events_scanned:,}" if last else "-",
            "Logs covered": f"{readable} of {len(snap.logs)} readable" if last else "-",
            "Rules active": f"{snap.active} of {snap.total}" if last else "-",
        }
        for key, value in values.items():
            self.stat_values[key].configure(text=value)

        notes = []
        if snap.security_note:
            notes.append(snap.security_note)
        if last is not None and last.error:
            notes.append(f"Last scan had a problem: {last.error}")
        if notes:
            self.note_label.configure(text="\n".join(notes))
            self.note_frame.grid(row=2, column=1, sticky="ew", padx=20, pady=(12, 0))
        else:
            self.note_frame.grid_forget()

    def _render_findings(self, snap: Snapshot) -> None:
        for child in self.findings_frame.winfo_children():
            child.destroy()
        self.finding_rows = []
        rows = snap.open_findings
        if not rows:
            self.findings_title.configure(text="Nothing to review.")
            message = ("New findings appear here after a scan." if snap.last_scan is None
                       else "Every finding has been reviewed. HomeSOC will email you if a scan finds something new.")
            ctk.CTkLabel(self.findings_frame, text=message, font=self.f_body, text_color=T.MUTED).grid(row=0, column=0, pady=40)
            return
        self.findings_title.configure(text=f"{len(rows)} new finding{'s' if len(rows) != 1 else ''}. Add known-good items to the baseline, or dismiss one-offs.")
        for index, finding in enumerate(rows):
            card = ctk.CTkFrame(self.findings_frame, fg_color=T.CARD_ALT, corner_radius=12, border_width=1, border_color=T.BORDER)
            card.grid(row=index, column=0, sticky="ew", padx=4, pady=5)
            card.grid_columnconfigure(2, weight=1)
            ctk.CTkLabel(
                card, text=finding.severity.upper(), font=self.f_chip, fg_color=T.SEVERITY[finding.severity],
                text_color="#ffffff", corner_radius=6, width=72, height=24,
            ).grid(row=0, column=0, padx=(14, 10), pady=(12, 0), sticky="w")
            ctk.CTkLabel(card, text=finding.title, font=self.f_bold, text_color=T.TEXT, anchor="w").grid(row=0, column=1, sticky="w", pady=(12, 0))
            ctk.CTkButton(
                card, text=finding.technique_id, font=self.f_link, width=80, height=24, fg_color="transparent",
                hover_color=T.BORDER, text_color=T.ACCENT, cursor="hand2",
                command=lambda u=technique_url(finding.technique_id): webbrowser.open(u),
            ).grid(row=0, column=2, sticky="w", padx=8, pady=(12, 0))
            when = f"{local_text(finding.last_time)} · {finding.event_count} event{'s' if finding.event_count != 1 else ''} · {finding.rule_id}"
            ctk.CTkLabel(card, text=when, font=self.f_small, text_color=T.MUTED).grid(row=0, column=3, sticky="e", padx=(8, 14), pady=(12, 0))
            details = "   ".join(f"{k}: {v}" for k, v in finding.key_fields.items()) or "-"
            ctk.CTkLabel(card, text=details, font=self.f_mono, text_color=T.MUTED, anchor="w", justify="left", wraplength=820).grid(
                row=1, column=1, columnspan=3, sticky="w", pady=(6, 0))
            buttons = ctk.CTkFrame(card, fg_color="transparent")
            buttons.grid(row=2, column=1, columnspan=3, sticky="e", padx=14, pady=(6, 12))
            baseline = self._small_button(buttons, "Add to baseline", lambda fid=finding.id: self.baseline_finding(fid))
            baseline.pack(side="left", padx=(0, 8))
            dismiss = self._small_button(buttons, "Dismiss", lambda fid=finding.id: self.dismiss_finding(fid))
            dismiss.pack(side="left")
            self.finding_rows.append({"id": finding.id, "card": card, "baseline": baseline, "dismiss": dismiss})

    def _render_history(self, history) -> None:
        tree = self.history_tree
        tree.delete(*tree.get_children())
        for f in history:
            details = "; ".join(f"{k}: {v}" for k, v in f.key_fields.items())
            state = {"new": "new", "dismissed": "dismissed", "baselined": "baselined", "suppressed": "matched baseline"}.get(f.state, f.state)
            tags = (f.severity,) if f.state == "new" else ("muted",)
            tree.insert("", "end", values=(local_text(f.last_time), f"{f.rule_id} {f.title}", f.severity.upper(), f.technique_id, f.event_count, state, details), tags=tags)

    def _render_rules(self, snap: Snapshot) -> None:
        tree = self.rules_tree
        tree.delete(*tree.get_children())
        for rule in self.rules:
            state = snap.coverage.get(rule.id, "blind")
            label = COVERAGE_LABELS[state] if snap.last_scan else "not scanned"
            tree.insert("", "end", values=(
                rule.id, rule.title, rule.technique_id, rule.technique_name, rule.tactic, rule.severity.upper(),
                label, snap.hit_counts.get(rule.id, 0),
            ), tags=(state,) if snap.last_scan and state != "active" else ())

    def _render_reports(self) -> None:
        tree = self.reports_tree
        tree.delete(*tree.get_children())
        self._report_paths = {}
        for path in list_reports()[:300]:
            parts = path.stem.split("-")
            label = path.name
            if len(parts) >= 4 and len(parts[1]) == 8:
                d, t = parts[1], parts[2]
                label = f"{d[:4]}-{d[4:6]}-{d[6:]} {t[:2]}:{t[2:4]}  ·  scan #{parts[3]}"
            iid = tree.insert("", "end", values=(label,))
            self._report_paths[iid] = path
        children = tree.get_children()
        if children:
            tree.selection_set(children[0])
            self._preview_report()
        else:
            self._set_report_text("No reports yet. Each scan writes one here.")

    def _set_report_text(self, text: str) -> None:
        self.report_text.configure(state="normal")
        self.report_text.delete("1.0", "end")
        self.report_text.insert("1.0", text)
        self.report_text.configure(state="disabled")

    def _preview_report(self) -> None:
        path = self._selected_report()
        if path is not None:
            try:
                self._set_report_text(path.read_text(encoding="utf-8"))
            except OSError as exc:
                self._set_report_text(f"Could not open the report: {exc}")

    def _selected_report(self) -> Path | None:
        selection = self.reports_tree.selection()
        return self._report_paths.get(selection[0]) if selection else None

    def _render_health(self, snap: Snapshot) -> None:
        tree = self.logs_tree
        tree.delete(*tree.get_children())
        for name, (state, error, count) in snap.logs.items():
            hint = fix_hint(name, state)
            if state == "error" and error:
                hint = error
            tags = () if state == "readable" else (("partial",) if state == "disabled" else ("blind",))
            tree.insert("", "end", values=(name, state, count, hint or "OK"), tags=tags)
        blind = self.blind_tree
        blind.delete(*blind.get_children())
        if snap.last_scan:
            by_log = {name.lower(): state for name, (state, _e, _n) in snap.logs.items()}
            for rule in self.rules:
                state = snap.coverage.get(rule.id)
                if state == "active":
                    continue
                fixes = []
                for log_name in rule.logs:
                    hint = fix_hint(log_name, by_log.get(log_name.lower(), "error"))
                    if hint and hint not in fixes:
                        fixes.append(hint)
                blind.insert("", "end", values=(f"{rule.id} {rule.title}", COVERAGE_LABELS[state], " / ".join(fixes)), tags=(state,))
            if not blind.get_children():
                blind.insert("", "end", values=("Every rule can see all of its logs.", "", ""), tags=("muted",))
        self._render_health_checks()

    def _render_health_checks(self) -> None:
        email = self.cfg["email"]
        last = self.snap.last_scan if self.snap else None
        values = {
            "Email alerts": ("on" if email.get("enabled") else "off") + (f", to {email.get('recipient')}" if email.get("recipient") else ", recipient not set"),
            "Credential Manager entry": self.health_info.get("keyring", "checking..."),
            f'Scheduled task "{TASK_NAME}"': self.health_info.get("task", "checking..."),
            "Data folder": paths.display_path(paths.data_dir()),
            "Last scan": (f"#{last.id} {local_text(last.finished_at)} ({last.kind}, {last.source})" + (f", problem: {last.error}" if last.error else "")) if last else "never",
            "Last email": (last.email_result or "-") if last else "-",
            "Version": f"HomeSOC {__version__}, {len(self.rules)} rules",
        }
        for name, value in values.items():
            self.check_values[name].configure(text=value)

    def _start_health_checks(self) -> None:
        if self.demo:
            self.health_info.update(task="not checked in demo mode", keyring="not checked in demo mode")
            self._render_health_checks()
            return
        cfg = self.cfg

        def work() -> None:
            self.events.put(("health", {"task": check_task(), "keyring": check_keyring(cfg)}))

        threading.Thread(target=work, name="homesoc-health", daemon=True).start()

    def _recheck(self) -> None:
        self.health_info.update(task="checking...", keyring="checking...")
        self._render_health_checks()
        self._start_health_checks()

    # Actions ------------------------------------------------------------------

    def start_scan(self) -> None:
        if self.scanning:
            return
        self.scanning = True
        self.scan_button.configure(state="disabled", text="Scanning...")
        self.progress.pack(pady=(10, 0), before=self.scan_message)
        self.progress.start()
        self.scan_message.configure(text="Reading the event logs...", text_color=T.MUTED)
        collector = FixtureCollector(self.fixtures) if self.demo else PowerShellCollector()
        mailer = (lambda result: "not sent (demo mode)") if self.demo else None

        def work() -> None:
            try:
                self.events.put(("done", run_scan(kind="manual", collector=collector, mailer=mailer)))
            except ScanBusy as exc:
                self.events.put(("busy", str(exc)))
            except Exception as exc:
                log.exception("Scan from the app failed")
                self.events.put(("error", f"{type(exc).__name__}: {exc}"))

        self.scan_thread = threading.Thread(target=work, name="homesoc-scan", daemon=True)
        self.scan_thread.start()

    def _scan_stopped(self) -> None:
        self.scanning = False
        self.progress.stop()
        self.progress.pack_forget()
        self.scan_button.configure(state="normal", text="Run scan now")

    def _poll(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "done":
                    self._scan_stopped()
                    result = payload
                    if result.error:
                        self.scan_message.configure(text=f"Finished with a problem: {result.error}", text_color=T.STATUS["action"])
                    else:
                        self.scan_message.configure(
                            text=f"Done: {len(result.new_findings)} new, {result.events_scanned:,} events scanned.", text_color=T.MUTED)
                    self.refresh()
                    if result.new_findings:
                        self.tabs.set("New findings")
                elif kind == "busy":
                    self._scan_stopped()
                    self.scan_message.configure(text=payload, text_color=T.STATUS["review"])
                elif kind == "error":
                    self._scan_stopped()
                    self.scan_message.configure(text=f"Scan failed: {payload}", text_color=T.STATUS["action"])
                elif kind == "health":
                    self.health_info.update(payload)
                    self._render_health_checks()
                    if self.snap:
                        self._render_hero(self.snap)
                elif kind == "call":
                    payload()
        except queue.Empty:
            pass
        if not self._closing:
            self._poll_id = self.after(150, self._poll)

    def call_soon(self, fn: Callable[[], None]) -> None:
        """Run fn on the Tk thread (safe to call from any thread, e.g. the tray icon)."""
        self.events.put(("call", fn))

    @staticmethod
    def _scan_marker(scan) -> tuple | None:
        return None if scan is None else (scan.id, scan.finished_at)

    def _watch(self) -> None:
        """Pick up scans that finished outside this window, e.g. the 06:00 task."""
        try:
            if not self.scanning:
                with Store() as store:
                    marker = self._scan_marker(store.last_scan())
                if marker != self._seen_scan:
                    self.refresh()
        except Exception:
            log.exception("Background refresh failed")
        if not self._closing:
            self._watch_id = self.after(WATCH_MS, self._watch)

    def show_window(self) -> None:
        self.deiconify()
        self.lift()
        self.focus_force()

    def baseline_finding(self, finding_id: int) -> None:
        with Store() as store:
            store.add_to_baseline(finding_id, utcnow())
        self.refresh()
        self.scan_message.configure(text="Added to the baseline: future matches stay quiet.", text_color=T.MUTED)

    def dismiss_finding(self, finding_id: int) -> None:
        with Store() as store:
            store.dismiss(finding_id, utcnow())
        self.refresh()
        self.scan_message.configure(text="Dismissed. A future match will alert again.", text_color=T.MUTED)

    def set_theme(self, mode: str) -> None:
        if mode not in config.THEMES:
            return
        self.mode = mode
        ctk.set_appearance_mode(mode)
        self.header_theme.set(mode.title())
        self.settings_theme.set(mode.title())
        self._style_trees()
        if self.snap is not None:
            self._render_findings(self.snap)  # fresh cards pick up the new corner colors
        self.cfg["ui"]["theme"] = mode
        config.save_config(self.cfg)

    def save_settings(self) -> None:
        sender = self.sender_entry.get().strip()
        recipient = self.recipient_entry.get().strip()
        for label, value in (("Sender", sender), ("Recipient", recipient)):
            if value and ("@" not in value or " " in value):
                self.settings_message.configure(text=f"{label} doesn't look like an email address.", text_color=T.STATUS["action"])
                return
        self.cfg["email"].update(enabled=bool(self.email_enabled.get()), sender=sender, recipient=recipient)
        self.cfg["ui"]["tray"] = bool(self.tray_enabled.get())
        config.save_config(self.cfg)
        self.settings_message.configure(text="Saved.", text_color=T.STATUS["clear"])
        self._render_health_checks()
        if not self.demo:
            self._recheck()

    def _open_technique(self, tree: ttk.Treeview, column: int) -> None:
        selection = tree.selection()
        if selection:
            technique = tree.item(selection[0], "values")[column]
            webbrowser.open(technique_url(str(technique)))

    def _startfile(self, path: Path) -> None:
        try:
            path.mkdir(parents=True, exist_ok=True) if not path.suffix else None
            os.startfile(str(path))  # type: ignore[attr-defined]
        except OSError as exc:
            self.scan_message.configure(text=f"Could not open: {exc}", text_color=T.STATUS["action"])

    def _open_reports_folder(self) -> None:
        self._startfile(paths.reports_dir())

    def _open_selected_report(self) -> None:
        path = self._selected_report()
        if path is not None:
            self._startfile(path)

    def close(self) -> None:
        self._closing = True
        if self.tray is not None:
            self.tray.stop()
        for after_id in (self._poll_id, self._watch_id):
            if after_id is None:
                continue
            try:
                self.after_cancel(after_id)
            except tk.TclError:
                pass
        # CustomTkinter's own after() callbacks are left alone: cancelling them
        # breaks its image cache if another window is created in this process.
        self.destroy()


def _use_demo_home() -> None:
    """Demo mode never touches the real data folder or sends real email."""
    if not os.environ.get(paths.ENV_HOME):
        os.environ[paths.ENV_HOME] = str(Path(tempfile.gettempdir()) / DEMO_HOME)


def run_app(fixtures: Path | None = None) -> int:
    if fixtures is not None:
        _use_demo_home()
    paths.ensure_dirs()
    tray = bool(config.load_config()["ui"].get("tray", True))
    app = HomeSOCApp(fixtures=fixtures, tray=tray)
    app.mainloop()
    return 0
