<#
.SYNOPSIS
    Removes HomeSOC for the current user. No admin rights needed.

.DESCRIPTION
    Removes:
      - the Task Scheduler task "HomeSOC Scan"
      - the Start menu, desktop and Startup shortcuts
      - the app data in %LOCALAPPDATA%\HomeSOC (database, reports, logs, config), unless -KeepData
      - the .venv folder next to this script, unless -KeepVenv

    Never removes the shared Credential Manager entry (service "homeapps-smtp"):
    other apps use it too.

    The one-time admin steps from HUMAN-STEPS are not undone automatically.
    This script prints the exact commands to undo them in an admin window.

    Run with -WhatIf first to see every step without changing anything.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1 -WhatIf

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1 -KeepData
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # Keep %LOCALAPPDATA%\HomeSOC (history, baseline, reports, config).
    [switch]$KeepData,
    # Keep the .venv folder.
    [switch]$KeepVenv
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$Repo      = $PSScriptRoot
$Venv      = Join-Path $Repo '.venv'
$TaskName  = 'HomeSOC Scan'
$DataDir   = Join-Path $env:LOCALAPPDATA 'HomeSOC'
$Shortcuts = @(
    (Join-Path ([Environment]::GetFolderPath('Programs')) 'HomeSOC.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Desktop')) 'HomeSOC.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Startup')) 'HomeSOC.lnk')
)

function Write-Step([string]$Text) {
    Write-Host ''
    Write-Host "==> $Text" -ForegroundColor Cyan
}

if ($WhatIfPreference) { Write-Host '(-WhatIf: nothing will be changed)' -ForegroundColor Yellow }

# 1. Scheduled task
Write-Step "Task Scheduler task '$TaskName'"
$task = Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction SilentlyContinue
if ($null -eq $task) {
    Write-Host '    Not registered.'
}
elseif ($PSCmdlet.ShouldProcess($TaskName, 'Unregister the scheduled task')) {
    Unregister-ScheduledTask -TaskName $TaskName -TaskPath '\' -Confirm:$false
}

# 2. Shortcuts (Start menu, desktop, Startup)
Write-Step 'Shortcuts'
foreach ($link in $Shortcuts) {
    if (Test-Path $link) {
        if ($PSCmdlet.ShouldProcess($link, 'Delete shortcut')) { Remove-Item -LiteralPath $link -Force }
    }
}

# 3. App data
Write-Step "App data ($DataDir)"
if ($KeepData) {
    Write-Host '    Keeping it (-KeepData).'
}
elseif (-not (Test-Path $DataDir)) {
    Write-Host '    Not found.'
}
elseif ($PSCmdlet.ShouldProcess($DataDir, 'Delete the database, reports, logs and config')) {
    try {
        Remove-Item -LiteralPath $DataDir -Recurse -Force
    }
    catch {
        Write-Warning "Could not delete everything in $DataDir. Close HomeSOC and run this again. ($($_.Exception.Message))"
    }
}

# 4. Virtual environment
Write-Step "Virtual environment ($Venv)"
if ($KeepVenv) {
    Write-Host '    Keeping it (-KeepVenv).'
}
elseif (-not (Test-Path $Venv)) {
    Write-Host '    Not found.'
}
elseif ($PSCmdlet.ShouldProcess($Venv, 'Delete the .venv folder')) {
    try {
        Remove-Item -LiteralPath $Venv -Recurse -Force
    }
    catch {
        Write-Warning "Could not delete $Venv. Close HomeSOC and run this again. ($($_.Exception.Message))"
    }
}

# 5. What is deliberately left alone
Write-Step 'Left in place on purpose'
Write-Host '    The Credential Manager entry "homeapps-smtp" is shared with other apps and was not touched.'
Write-Host ''
Write-Host '    The one-time admin steps were not undone. To undo them, open PowerShell with'
Write-Host '    "Run as administrator" and run the ones you did:'
Write-Host "      net localgroup ""Event Log Readers"" $env:USERNAME /delete"
Write-Host '      wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:false'
Write-Host '      auditpol /set /subcategory:"User Account Management" /success:disable   (only if you turned it on for HomeSOC)'
Write-Host '    Then sign out and back in.'
Write-Host ''
Write-Host 'HomeSOC is uninstalled. The repository folder itself was not deleted.' -ForegroundColor Green
