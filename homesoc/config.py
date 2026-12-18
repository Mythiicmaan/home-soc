"""config.toml in the data folder: email settings and UI theme. Never holds secrets."""

from __future__ import annotations

import copy
import json
import os
import tomllib
from pathlib import Path
from typing import Any

from homesoc import paths

DEFAULTS: dict[str, dict[str, Any]] = {
    "email": {
        "enabled": True,
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "sender": "",
        "recipient": "",
        "keyring_service": "homeapps-smtp",
    },
    "ui": {
        "theme": "dark",
        "tray": True,
    },
}

THEMES = ("dark", "light")


def _merge(defaults: dict, loaded: dict) -> dict:
    merged = copy.deepcopy(defaults)
    for section, values in loaded.items():
        if isinstance(values, dict):
            merged.setdefault(section, {}).update(values)
    return merged


def load_config(path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Load config.toml, creating it with defaults if it does not exist."""
    path = path or paths.config_path()
    if not path.exists():
        save_config(DEFAULTS, path)
        return copy.deepcopy(DEFAULTS)
    with path.open("rb") as fh:
        loaded = tomllib.load(fh)
    cfg = _merge(DEFAULTS, loaded)
    if cfg["ui"].get("theme") not in THEMES:
        cfg["ui"]["theme"] = "dark"
    if not isinstance(cfg["ui"].get("tray"), bool):
        cfg["ui"]["tray"] = True
    return cfg


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        # JSON string escaping is valid TOML basic-string escaping.
        return json.dumps(value, ensure_ascii=False)
    raise TypeError(f"Unsupported config value type: {type(value).__name__}")


def dumps(cfg: dict[str, dict[str, Any]]) -> str:
    lines = ["# HomeSOC settings. Secrets never go here: the SMTP password lives in", "# Windows Credential Manager (keyring)."]
    for section, values in cfg.items():
        lines.append("")
        lines.append(f"[{section}]")
        for key, value in values.items():
            lines.append(f"{key} = {_toml_value(value)}")
    return "\n".join(lines) + "\n"


def save_config(cfg: dict[str, dict[str, Any]], path: Path | None = None) -> None:
    path = path or paths.config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".toml.tmp")
    tmp.write_text(dumps(cfg), encoding="utf-8")
    os.replace(tmp, path)
