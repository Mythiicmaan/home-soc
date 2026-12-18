"""Command line: `homesoc scan`, `homesoc baseline`, `homesoc status`, `homesoc gui`, ..."""

from __future__ import annotations

import argparse
import sys

from homesoc import __version__, config, paths


def _cmd_init(args: argparse.Namespace) -> int:
    paths.ensure_dirs()
    config.load_config()
    print(f"Data folder ready: {paths.display_path(paths.data_dir())}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="homesoc", description="Triage this PC's event logs.")
    parser.add_argument("--version", action="version", version=f"homesoc {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="create the data folder and a default config.toml")
    p_init.set_defaults(func=_cmd_init)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


def gui_main() -> int:
    return main(["gui", *sys.argv[1:]])
