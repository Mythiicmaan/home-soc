"""Command line: `homesoc scan`, `homesoc baseline`, `homesoc status`, `homesoc gui`, ...

Exit codes: 0 ok (with or without findings), 1 error, 3 another scan is running
(0 for --scheduled, so Task Scheduler's IgnoreNew stays quiet).
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from homesoc import __version__, config, paths

log = logging.getLogger(__name__)


def _out(text: str = "") -> None:
    # pythonw has no console; print() is then a no-op, which is fine.
    print(text)


def _collector(args: argparse.Namespace):
    from homesoc.collectors import FixtureCollector, PowerShellCollector

    if getattr(args, "fixtures", None):
        return FixtureCollector(Path(args.fixtures))
    return PowerShellCollector()


def _print_result(result) -> None:
    if result.skipped:
        _out(result.message)
        return
    _out(f"Status: {result.status_text}")
    _out(f"Scan #{result.scan_id} ({result.kind}): {result.events_scanned} events, "
         f"{len(result.new_findings)} new findings, {result.suppressed} matched the baseline")
    for finding in result.new_findings:
        _out(f"  [{finding.severity.upper()}] {finding.rule_id} {finding.title} ({finding.technique_id})")
    if result.security_note:
        _out(f"Note: {result.security_note}")
    if result.error:
        _out(f"Problem: {result.error}")
    _out(f"Email: {result.email}")
    if result.report_path:
        _out(f"Report: {paths.display_path(result.report_path)}")


def _cmd_scan(args: argparse.Namespace) -> int:
    from homesoc.lock import ScanBusy
    from homesoc.scan import run_scan
    from homesoc.timeutil import parse_duration

    try:
        since = parse_duration(args.since) if args.since else None
        result = run_scan(
            kind="cli",
            since=since,
            scheduled=args.scheduled,
            collector=_collector(args),
            send_email=not args.no_email,
        )
    except ScanBusy as exc:
        _out(str(exc))
        return 0 if args.scheduled else 3
    except Exception as exc:
        log.exception("Scan failed")
        _out(f"Scan failed: {exc}")
        return 1
    _print_result(result)
    return 1 if result.error else 0


def _cmd_baseline(args: argparse.Namespace) -> int:
    from homesoc.lock import ScanBusy
    from homesoc.scan import run_scan
    from homesoc.timeutil import parse_duration

    try:
        result = run_scan(kind="baseline", since=parse_duration(args.since), baseline=True, collector=_collector(args))
    except ScanBusy as exc:
        _out(str(exc))
        return 3
    except Exception as exc:
        log.exception("Baseline failed")
        _out(f"Baseline failed: {exc}")
        return 1
    _out(f"Baseline: added {result.suppressed} known-good item(s) from the last {args.since}.")
    _print_result(result)
    return 1 if result.error else 0


def _cmd_status(args: argparse.Namespace) -> int:
    from homesoc.scan import snapshot
    from homesoc.timeutil import local_text

    snap = snapshot()
    _out(f"Status: {snap.text}")
    _out(f"Last scan: {local_text(snap.last_scan.finished_at) if snap.last_scan else 'never'}")
    _out(f"Next scheduled scan: {local_text(snap.next_run)}")
    for finding in snap.open_findings:
        _out(f"  [{finding.severity.upper()}] #{finding.id} {finding.rule_id} {finding.title} ({finding.technique_id})")
    if snap.security_note:
        _out(f"Note: {snap.security_note}")
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    paths.ensure_dirs()
    config.load_config()
    _out(f"Data folder ready: {paths.display_path(paths.data_dir())}")
    return 0


def _cmd_icon(args: argparse.Namespace) -> int:
    from homesoc.icon import write_icon

    out = write_icon(Path(args.out) if args.out else None)
    _out(f"Icon written: {out}")
    return 0


def _cmd_gui(args: argparse.Namespace) -> int:
    from homesoc.gui.app import run_app

    return run_app(fixtures=Path(args.fixtures) if args.fixtures else None)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="homesoc", description="Triage this PC's Windows event logs.")
    parser.add_argument("--version", action="version", version=f"homesoc {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="also log to the console")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan the event logs now")
    p_scan.add_argument("--since", default=None, help="how far back to look, e.g. 24h or 7d (default 24h)")
    p_scan.add_argument("--scheduled", action="store_true", help="used by the scheduled task: scan only if due")
    p_scan.add_argument("--fixtures", metavar="DIR", help="read fake events from JSON files instead of the live logs")
    p_scan.add_argument("--no-email", action="store_true", help="never send an alert email for this scan")
    p_scan.set_defaults(func=_cmd_scan)

    p_base = sub.add_parser("baseline", help="scan and mark everything found as known-good")
    p_base.add_argument("--since", default="7d", help="how far back to learn from (default 7d)")
    p_base.add_argument("--fixtures", metavar="DIR", help="read fake events from JSON files")
    p_base.set_defaults(func=_cmd_baseline)

    p_status = sub.add_parser("status", help="show the current status without scanning")
    p_status.set_defaults(func=_cmd_status)

    p_init = sub.add_parser("init", help="create the data folder and a default config.toml")
    p_init.set_defaults(func=_cmd_init)

    p_icon = sub.add_parser("icon", help="generate the shield app icon (.ico)")
    p_icon.add_argument("--out", help="where to write it (default assets/homesoc.ico)")
    p_icon.set_defaults(func=_cmd_icon)

    p_gui = sub.add_parser("gui", help="open the desktop app")
    p_gui.add_argument("--fixtures", metavar="DIR", help="demo mode: scans read fake events")
    p_gui.set_defaults(func=_cmd_gui)
    return parser


def _use_demo_home_for_fixtures(args: argparse.Namespace) -> None:
    """Fake events never go into the real data folder (and so never trigger real email)."""
    import os
    import tempfile

    if getattr(args, "fixtures", None) and not os.environ.get(paths.ENV_HOME):
        os.environ[paths.ENV_HOME] = str(Path(tempfile.gettempdir()) / "HomeSOC-demo")
        _out(f"Demo mode: using {paths.display_path(paths.data_dir())} for data, not your real HomeSOC folder.")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _use_demo_home_for_fixtures(args)
    if args.command != "icon":  # the icon needs no data folder
        from homesoc.applog import setup_logging

        setup_logging(verbose=args.verbose)
    return int(args.func(args) or 0)


def gui_main() -> int:
    return main(["gui", *sys.argv[1:]])
