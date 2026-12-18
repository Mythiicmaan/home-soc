<#
.SYNOPSIS
    Installs HomeSOC for the current user. No admin rights needed.

.DESCRIPTION
    1. Creates .venv next to this script with "py -3.14 -m venv .venv".
    2. Installs the pinned packages from requirements.txt.
    3. Generates the shield icon and the default config in %LOCALAPPDATA%\HomeSOC.
    4. Registers the Task Scheduler task "HomeSOC Scan": daily at 06:00 and at
       logon, runs as you (only while you are signed in), never elevated.
    5. Creates Start menu and desktop shortcuts.

    It never asks for admin rights and refuses to run from an elevated window.
    The one-time admin steps (Security log access, Task Scheduler log) are
    manual: see HUMAN-STEPS in README.md.

    Run with -WhatIf first to see every step without changing anything.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -WhatIf

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # Skip the desktop shortcut (the Start menu shortcut is always created).
    [switch]$NoDesktopShortcut
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$Repo      = $PSScriptRoot
$Venv      = Join-Path $Repo '.venv'
$Python    = Join-Path $Venv 'Scripts\python.exe'
$PythonW   = Join-Path $Venv 'Scripts\pythonw.exe'
$Icon      = Join-Path $Repo 'assets\homesoc.ico'
$Reqs      = Join-Path $Repo 'requirements.txt'
$TaskName  = 'HomeSOC Scan'
$DataDir   = Join-Path $env:LOCALAPPDATA 'HomeSOC'
$StartMenu = Join-Path ([Environment]::GetFolderPath('Programs')) 'HomeSOC.lnk'
$Desktop   = Join-Path ([Environment]::GetFolderPath('Desktop')) 'HomeSOC.lnk'
$UserId    = "$env:USERDOMAIN\$env:USERNAME"

function Write-Step([string]$Text) {
    Write-Host ''
    Write-Host "==> $Text" -ForegroundColor Cyan
}

function Invoke-Checked([string]$What, [scriptblock]$Block) {
    & $Block
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)." }
}

function New-HomeSOCShortcut([string]$Path) {
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($Path)
    $link.TargetPath = $PythonW
    $link.Arguments = '-m homesoc gui'
    $link.WorkingDirectory = $Repo
    $link.IconLocation = "$Icon,0"
    $link.Description = 'HomeSOC: event log triage for this PC'
    $link.Save()
}

# 0. Per-user only: refuse an elevated window so the venv, task and shortcuts belong to you.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$windowsPrincipal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($windowsPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Please run install.ps1 from a normal PowerShell window, not "Run as administrator". HomeSOC installs per user.'
}

Write-Host "Installing HomeSOC for $UserId from $Repo"
if ($WhatIfPreference) { Write-Host '(-WhatIf: nothing will be changed)' -ForegroundColor Yellow }

# 1. Python virtual environment
Write-Step 'Python 3.14 virtual environment (.venv)'
if (Test-Path $Python) {
    Write-Host "    Already there: $Venv"
}
elseif ($PSCmdlet.ShouldProcess($Venv, 'Create a venv with py -3.14 -m venv')) {
    if (-not (Get-Command py -ErrorAction SilentlyContinue)) {
        throw 'The Python launcher "py" was not found. Install Python 3.14 from python.org (with the py launcher) first.'
    }
    Invoke-Checked 'py -3.14 -m venv' { & py -3.14 -m venv $Venv }
}

# 2. Pinned packages
Write-Step 'Pinned packages from requirements.txt'
if ($PSCmdlet.ShouldProcess($Reqs, 'pip install -r requirements.txt into .venv')) {
    Invoke-Checked 'pip install' { & $Python -m pip install --disable-pip-version-check -r $Reqs }
}

# 3. Icon and data folder (config.toml with defaults)
Write-Step "Icon and data folder ($DataDir)"
if ($PSCmdlet.ShouldProcess($Icon, 'Generate the shield icon and create the data folder')) {
    Push-Location $Repo
    try {
        Invoke-Checked 'homesoc icon' { & $Python -m homesoc icon }
        Invoke-Checked 'homesoc init' { & $Python -m homesoc init }
    }
    finally {
        Pop-Location
    }
}

# 4. Scheduled task: daily 06:00 + at logon, one action that decides if a scan is due.
Write-Step "Task Scheduler task '$TaskName' (daily 06:00 + at logon, runs as you, never elevated)"
$exe       = if ($PythonW -match ' ') { '"' + $PythonW + '"' } else { $PythonW }
$action    = New-ScheduledTaskAction -Execute $exe -Argument '-m homesoc scan --scheduled' -WorkingDirectory $Repo
$daily     = New-ScheduledTaskTrigger -Daily -At '06:00'
$atLogon   = New-ScheduledTaskTrigger -AtLogOn -User $UserId
$settings  = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount 3 `
                -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable `
                -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                -ExecutionTimeLimit (New-TimeSpan -Hours 1)
$taskUser  = New-ScheduledTaskPrincipal -UserId $UserId -LogonType Interactive -RunLevel Limited
$taskText  = 'HomeSOC: scan this PC''s event logs daily at 06:00, and at logon if the daily scan is overdue.'
if ($PSCmdlet.ShouldProcess($TaskName, 'Register the scheduled task (current user, not elevated)')) {
    try {
        Register-ScheduledTask -TaskName $TaskName -TaskPath '\' -Action $action -Trigger @($daily, $atLogon) `
            -Settings $settings -Principal $taskUser -Description $taskText -Force | Out-Null
        Write-Host '    Registered with both triggers.'
    }
    catch {
        Write-Warning "Windows refused the at-logon trigger ($($_.Exception.Message)). Registering the daily 06:00 trigger only."
        Register-ScheduledTask -TaskName $TaskName -TaskPath '\' -Action $action -Trigger $daily `
            -Settings $settings -Principal $taskUser -Description $taskText -Force | Out-Null
    }
}

# 5. Shortcuts
Write-Step 'Start menu and desktop shortcuts'
if ($PSCmdlet.ShouldProcess($StartMenu, 'Create the Start menu shortcut')) {
    New-HomeSOCShortcut $StartMenu
}
if ($NoDesktopShortcut) {
    Write-Host '    Skipping the desktop shortcut (-NoDesktopShortcut).'
}
elseif ($PSCmdlet.ShouldProcess($Desktop, 'Create the desktop shortcut')) {
    New-HomeSOCShortcut $Desktop
}

Write-Host ''
Write-Host 'Done. Next: work through HUMAN-STEPS in README.md (email, Security log access,' -ForegroundColor Green
Write-Host 'Task Scheduler log, baseline, first scan, hubwatch).' -ForegroundColor Green
