"""A Markdown report per scan, in %LOCALAPPDATA%\\HomeSOC\\reports."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from homesoc import paths
from homesoc.rules import Rule, technique_url
from homesoc.status import COVERAGE_LABELS, fix_hint
from homesoc.timeutil import format_duration, local_text

if TYPE_CHECKING:
    from homesoc.scan import ScanResult


def _cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").strip() or "-"


def render(result: "ScanResult", rules: list[Rule]) -> str:
    by_id = {r.id: r for r in rules}
    lines = [
        "# HomeSOC scan report",
        "",
        f"- **Status:** {result.status_text}",
        f"- **Scan:** #{result.scan_id} ({result.kind}, {result.source} collector)",
        f"- **Finished:** {local_text(result.finished)}",
        f"- **Window:** last {format_duration(result.window)} (since {local_text(result.window_start)})",
        f"- **Events scanned:** {result.events_scanned}",
        f"- **New findings:** {len(result.new_findings)}",
        f"- **Matched the baseline (not new):** {result.suppressed}",
    ]
    if result.error:
        lines.append(f"- **Problem:** {_cell(result.error)}")
    if result.security_note:
        lines += ["", f"> **Note:** {result.security_note}"]

    lines += ["", "## New findings", ""]
    if result.new_findings:
        lines.append("| Severity | Rule | ATT&CK | Last seen | Events | Details |")
        lines.append("|---|---|---|---|---|---|")
        for f in result.new_findings:
            details = "; ".join(f"{k}: {v}" for k, v in f.key_fields.items())
            lines.append(
                f"| {f.severity.upper()} | {_cell(f.rule_id + ' ' + f.title)} | "
                f"[{f.technique_id}]({technique_url(f.technique_id)}) | {local_text(f.last_time)} | "
                f"{f.event_count} | {_cell(details)} |"
            )
    else:
        lines.append("None.")

    lines += ["", "## Rule coverage", "", "| Rule | ATT&CK | Coverage | Logs |", "|---|---|---|---|"]
    for rule_id, state in result.coverage.items():
        rule = by_id.get(rule_id)
        if rule is None:
            continue
        lines.append(
            f"| {_cell(rule.id + ' ' + rule.title)} | {rule.technique_id} | "
            f"{COVERAGE_LABELS[state]} | {_cell(', '.join(rule.logs))} |"
        )

    lines += ["", "## Logs", "", "| Log | State | Events | What to do |", "|---|---|---|---|"]
    for name, (state, error, count) in result.logs.items():
        hint = fix_hint(name, state)
        if error and state == "error":
            hint = f"{hint} ({error})"
        lines.append(f"| {_cell(name)} | {state} | {count} | {_cell(hint)} |")

    lines += ["", "## Email", "", _cell(result.email), ""]
    return "\n".join(lines)


def write_report(result: "ScanResult", rules: list[Rule]) -> Path:
    folder = paths.reports_dir()
    folder.mkdir(parents=True, exist_ok=True)
    stamp = result.finished.astimezone().strftime("%Y%m%d-%H%M%S")
    path = folder / f"scan-{stamp}-{result.scan_id}.md"
    path.write_text(render(result, rules), encoding="utf-8")
    return path


def list_reports() -> list[Path]:
    folder = paths.reports_dir()
    if not folder.exists():
        return []
    return sorted(folder.glob("scan-*.md"), key=lambda p: p.stat().st_mtime, reverse=True)
