"""Colors and fonts for the security-console look. Tuples are (light, dark)."""

from __future__ import annotations

BG = ("#f3f5f9", "#0b0f14")
CARD = ("#ffffff", "#141a22")
CARD_ALT = ("#f6f8fb", "#1a212b")
BORDER = ("#d7dde5", "#263040")
TEXT = ("#1f2328", "#e6edf3")
MUTED = ("#59636e", "#8b98a8")
ACCENT = ("#0969da", "#4493f8")
ACCENT_HOVER = ("#0757b8", "#2f7de0")

STATUS = {
    "clear": ("#1a7f37", "#3fb950"),
    "review": ("#9a6700", "#d29922"),
    "action": ("#cf222e", "#f85149"),
    "none": ("#6e7781", "#8b98a8"),
}
SEVERITY = {
    "high": ("#cf222e", "#da3633"),
    "medium": ("#bc4c00", "#d1721f"),
    "low": ("#0969da", "#2f6fd0"),
}
COVERAGE = {
    "active": ("#1a7f37", "#3fb950"),
    "partial": ("#9a6700", "#d29922"),
    "blind": ("#cf222e", "#f85149"),
}
SEG_BG = ("#e4e9f0", "#1a212b")
SEG_SELECTED = ("#c8dcfb", "#2f6fd0")
SEG_SELECTED_HOVER = ("#b3cff8", "#2a63bb")
SEG_HOVER = ("#d5dce6", "#263040")
WARN_BG = ("#fff8c5", "#2b2410")
WARN_TEXT = ("#7d4e00", "#e3b341")

# ttk.Treeview colors per mode (Treeview does not understand (light, dark) tuples).
TREE = {
    "dark": {"bg": "#141a22", "fg": "#e6edf3", "head": "#1a212b", "sel": "#1f4b8f", "muted": "#8b98a8"},
    "light": {"bg": "#ffffff", "fg": "#1f2328", "head": "#eef1f5", "sel": "#cfe2ff", "muted": "#59636e"},
}

FONT_FAMILY = "Segoe UI"
MONO_FAMILY = "Consolas"


def pick(pair: tuple[str, str], mode: str) -> str:
    return pair[1] if mode == "dark" else pair[0]
