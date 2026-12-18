"""M1: dependencies import, paths resolve at runtime, config round-trips."""

from __future__ import annotations

import importlib

import pytest

from homesoc import config, paths


@pytest.mark.parametrize("module", ["tkinter", "customtkinter", "PIL.Image", "yaml", "keyring", "pystray"])
def test_dependency_imports(module):
    importlib.import_module(module)


def test_tk_is_available():
    import tkinter

    assert tkinter.TkVersion >= 8.6


def test_data_dir_uses_override(isolated_home):
    assert paths.data_dir() == isolated_home
    assert paths.config_path().parent == isolated_home


def test_data_dir_defaults_to_localappdata(monkeypatch, tmp_path):
    monkeypatch.delenv("HOMESOC_HOME", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert paths.data_dir() == tmp_path / "HomeSOC"


def test_default_config_created_and_round_trips(isolated_home):
    cfg = config.load_config()
    assert paths.config_path().exists()
    assert cfg["email"]["enabled"] is True
    assert cfg["email"]["smtp_port"] == 587
    assert cfg["email"]["keyring_service"] == "homeapps-smtp"
    assert cfg["ui"]["theme"] == "dark"

    cfg["email"]["recipient"] = 'someone@example.com "quoted"'
    cfg["ui"]["theme"] = "light"
    config.save_config(cfg)
    again = config.load_config()
    assert again == cfg


def test_config_fills_missing_keys(isolated_home):
    paths.config_path().write_text('[ui]\ntheme = "purple"\n', encoding="utf-8")
    cfg = config.load_config()
    assert cfg["ui"]["theme"] == "dark"
    assert cfg["email"]["smtp_host"] == "smtp.gmail.com"


def test_display_path_hides_profile(monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Profiles\someone\AppData\Local")
    monkeypatch.setenv("USERPROFILE", r"C:\Profiles\someone")
    monkeypatch.setenv("TEMP", r"C:\Profiles\someone\AppData\Local\Temp")
    assert paths.display_path(r"C:\Profiles\someone\AppData\Local\HomeSOC\reports") == r"%LOCALAPPDATA%\HomeSOC\reports"
    assert paths.display_path(r"C:\Profiles\someone\AppData\Local\Temp\x") == r"%TEMP%\x"
    assert paths.display_path(r"C:\Profiles\someone\Desktop") == r"%USERPROFILE%\Desktop"
    assert paths.display_path(r"D:\elsewhere") == r"D:\elsewhere"
