"""Static checks of install.ps1 / uninstall.ps1 / homesoc.cmd / collect.ps1.

The build never runs these scripts (they touch Task Scheduler and shortcuts),
so these tests read them as text: structure, required settings, and the
things they must never do.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from homesoc import TASK_NAME
from homesoc.collectors import SCRIPT as COLLECT
from homesoc.paths import repo_root

ROOT = repo_root()
INSTALL = ROOT / "install.ps1"
UNINSTALL = ROOT / "uninstall.ps1"
CMD = ROOT / "homesoc.cmd"


def strip_powershell(text: str) -> str:
    """Remove comments and string contents so brackets can be counted."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("<#", i):
            end = text.find("#>", i + 2)
            i = n if end < 0 else end + 2
        elif c == "#":
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif c == "'":
            i += 1
            while i < n:
                if text[i] == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        i += 2
                        continue
                    break
                i += 1
            i += 1
            out.append("''")
        elif c == '"':
            i += 1
            depth = 0
            while i < n:
                if text[i] == "`":
                    i += 2
                    continue
                if text.startswith("$(", i):
                    depth += 1
                    i += 2
                    continue
                if text[i] == ")" and depth:
                    depth -= 1
                elif text[i] == '"' and not depth:
                    if i + 1 < n and text[i + 1] == '"':
                        i += 2
                        continue
                    break
                i += 1
            i += 1
            out.append('""')
        elif c == "`":
            i += 2  # escaped character or line continuation
        else:
            out.append(c)
            i += 1
    return "".join(out)


def assert_balanced(code: str) -> None:
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[tuple[str, int]] = []
    line = 1
    for ch in code:
        if ch == "\n":
            line += 1
        elif ch in "([{":
            stack.append((ch, line))
        elif ch in pairs:
            assert stack, f"unexpected {ch!r} on line {line}"
            opener, opened = stack.pop()
            assert opener == pairs[ch], f"{ch!r} on line {line} closes {opener!r} from line {opened}"
    assert not stack, f"unclosed {stack[-1][0]!r} from line {stack[-1][1]}"


@pytest.mark.parametrize("script", [INSTALL, UNINSTALL, COLLECT], ids=["install", "uninstall", "collect"])
def test_script_is_ascii_and_balanced(script: Path):
    raw = script.read_bytes()
    raw.decode("ascii")  # Windows PowerShell 5.1 reads BOM-less files as ANSI
    assert_balanced(strip_powershell(raw.decode("ascii")))


def test_bracket_checker_catches_mistakes():
    with pytest.raises(AssertionError):
        assert_balanced(strip_powershell("if ($a) { Write-Host 'x' "))
    with pytest.raises(AssertionError):
        assert_balanced(strip_powershell("foo(]"))
    assert_balanced(strip_powershell("Write-Host \"a $(Get-Date) ) b\" # ( comment\n<# { #>"))


@pytest.mark.parametrize("script", [INSTALL, UNINSTALL], ids=["install", "uninstall"])
def test_scripts_support_whatif_and_never_elevate(script: Path):
    text = script.read_text("ascii")
    assert "SupportsShouldProcess = $true" in text
    assert "$PSCmdlet.ShouldProcess(" in text
    lowered = text.lower()
    for forbidden in ("-verb runas", "runlevel highest", "start-process", "requireadministrator", "invoke-webrequest",
                      "invoke-restmethod", "downloadfile", "pyinstaller"):
        assert forbidden not in lowered, forbidden


@pytest.mark.parametrize("script", [INSTALL, UNINSTALL, CMD], ids=["install", "uninstall", "cmd"])
def test_scripts_have_no_hardcoded_profile_paths(script: Path):
    text = script.read_text("ascii")
    assert not re.search(r"[A-Za-z]:\\Users\\", text, re.IGNORECASE)
    assert not re.search(r"[A-Za-z]:\\projects", text, re.IGNORECASE)
    assert "$env:LOCALAPPDATA" in text or script == CMD
    assert "$PSScriptRoot" in text or script == CMD


def test_install_registers_the_task_as_specified():
    text = INSTALL.read_text("ascii")
    assert f"$TaskName  = '{TASK_NAME}'" in text
    assert "-TaskPath '\\'" in text
    assert "-Daily -At '06:00'" in text
    assert "-AtLogOn -User $UserId" in text
    assert "-MultipleInstances IgnoreNew" in text
    assert "-RestartCount 3" in text
    assert "-RestartInterval (New-TimeSpan -Minutes 1)" in text
    assert "-RunLevel Limited" in text
    assert "-LogonType Interactive" in text
    assert "'-m homesoc scan --scheduled'" in text
    assert "py -3.14 -m venv" in text
    assert "-r $Reqs" in text
    # shortcuts with the icon, started with pythonw so no console window appears
    assert "'-m homesoc gui'" in text and "IconLocation" in text and "Scripts\\pythonw.exe" in text
    assert "GetFolderPath('Programs')" in text and "GetFolderPath('Desktop')" in text


def test_install_leaves_admin_steps_manual():
    lowered = INSTALL.read_text("ascii").lower()
    for admin_step in ("net localgroup", "wevtutil", "auditpol", "add-localgroupmember"):
        assert admin_step not in lowered, admin_step
    assert "isinrole" in lowered  # refuses an elevated window


def test_uninstall_removes_everything_it_should():
    text = UNINSTALL.read_text("ascii")
    assert "Unregister-ScheduledTask -TaskName $TaskName -TaskPath '\\'" in text
    for folder in ("Programs", "Desktop", "Startup"):
        assert f"GetFolderPath('{folder}')" in text
    assert "[switch]$KeepData" in text and "if ($KeepData)" in text
    assert "Remove-Item -LiteralPath $DataDir -Recurse -Force" in text
    # documents reverting the admin steps, but never runs them
    assert 'Event Log Readers"" $env:USERNAME /delete' in text
    assert "wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:false" in text
    for line in text.splitlines():
        stripped = line.strip().lower()
        if stripped.startswith(("net ", "wevtutil", "auditpol", "cmdkey")):
            pytest.fail(f"uninstall runs an admin or credential command: {line}")
    assert "keyring" not in text.lower() and "cmdkey" not in text.lower()


def test_cmd_wrapper_uses_the_venv():
    text = CMD.read_text("ascii")
    assert "%~dp0.venv\\Scripts\\python.exe" in text
    assert "-m homesoc %*" in text
