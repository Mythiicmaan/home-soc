# HomeSOC build plan

Each milestone is done when its acceptance criteria pass under `pytest`. It is committed right after that. Build rules for every milestone:
- Never read live event logs; use fake events only.
- Never run anything elevated, `install.ps1` or `schtasks`.
- Tests write only to temp folders.

## Progress

- [x] M0 preflight and plan
- [x] M1 skeleton
- [x] M2 rules and collector
- [x] M3 storage, scan engine, CLI
- [x] M4 email
- [x] M5 desktop app
- [x] M6 install and uninstall
- [x] M7 README and screenshots
- [ ] Stretch: tray icon

## M0. Preflight and plan
- [x] Every flagged fact web-checked; findings and design changes are in DECISIONS.md.
- [x] PLAN.md (this file).

## M1. Skeleton and dependencies
- The venv is created with `py -3.14 -m venv .venv`, and every requirement is pinned in `requirements.txt`. Test tools are in `requirements-dev.txt`.
- The package layout is `homesoc/` (with `__main__` so `python -m homesoc` works), `rules/`, `tests/` and `tests/fixtures/`.
- `paths.py` resolves the data folder from `HOMESOC_HOME`, falling back to `%LOCALAPPDATA%\HomeSOC`. No username or profile path is hardcoded.
- `config.py` creates a default `config.toml` (email on, Gmail SMTP on port 587, keyring service `homeapps-smtp`, dark theme) and reads and writes it.
- **Acceptance:**
  - Tests import tkinter, customtkinter, PIL, yaml and keyring.
  - A default config is created in a temp `HOMESOC_HOME` and reads back the same.

## M2. Rules engine and collector
- `rules/*.yaml` schema:
  - Required: id, title, ATT&CK technique and name, severity, sources (log, provider, event IDs), field matches, fingerprint.
  - Optional: threshold (count, window, group_by).
  - The loader validates every rule and rejects bad ones with a clear error.
- The 6 rules: 7045 service installed, task registered (106), 4625 burst, 4720 account created, 1102/104 log cleared, Defender 1116.
- The event model is parsed from fixture JSON (a `Data` dictionary) or from event XML (`EventData` / `UserData`).
- `FixtureCollector` reads `*.json` files. `PowerShellCollector` runs `collect.ps1` once per scan and reports each log as readable, unreadable, disabled or missing. Tests mock it.
- Coverage: each rule is Active, Partial or Blind, depending on the status of its logs.
- **Acceptance:**
  - Each rule fires on its fixture and does not fire on a near miss (wrong provider, wrong ID, field mismatch).
  - A 4625 burst just above the threshold fires; one just below does not.
  - The XML parser reads EventData and UserData.
  - Coverage states are computed correctly.

## M3. Storage, scan engine, CLI, reports, lock
- SQLite tables: scans, log status per scan, seen events (unique on log and record ID), findings, finding events, baseline.
- The scan engine:
  - Collects events, deduplicates them, and matches rules.
  - Suppresses baselined fingerprints.
  - Stores findings and writes a Markdown report to `reports/`.
  - Returns a result with status and coverage.
- Status logic over open findings: All clear (green), Review (amber, low or medium only), Action needed (red, any high). The coverage suffix appears whenever any rule is not Active.
- Single-instance lock: an in-process lock plus an OS file lock (`msvcrt`), so overlapping scans are refused.
- CLI:
  - `scan --since 24h`, `scan --scheduled` (the due logic in DECISIONS D3), `scan --fixtures DIR`
  - `baseline --since 7d`, `status`, `init`, `icon`, `gui`
- **Acceptance:**
  - An event seen by two overlapping scans gives one finding and one email.
  - A baselined fingerprint gives All clear.
  - The status logic gives all three states.
  - A Blind rule shows coverage and never a bare "All clear".
  - Dismiss and Add to baseline behave as specified.
  - The lock refuses a second scan.
  - The scheduled-due logic is correct around 06:00.
  - A CLI smoke test runs `python -m homesoc scan --fixtures` in a subprocess with a timeout.

## M4. Email
- Reads the `[email]` section of config.toml. The password comes from `keyring.get_password(keyring_service, sender)` and is never logged.
- SMTP with STARTTLS on port 587. Email is sent only when a scan creates new findings. The subject shows "Review" or "Action needed" and the count.
- A missing password, sender or recipient is reported in the result, the report and the Health tab, never as a crash.
- **Acceptance:**
  - A mocked SMTP server confirms there is no email for all-clear scans and exactly one email for new findings.
  - The subject format is checked.
  - A missing keyring entry is handled.
  - The password never appears in logs.

## M5. Desktop app
- The app is built with CustomTkinter: dark by default with a light toggle.
- Header: "HomeSOC" with "by Mythiicmaan".
- The hero status card shows status, coverage, last scan, next scheduled scan, events scanned, logs covered and a note when the Security log is unreadable.
- "Run scan now" runs the scan on a worker thread, with a running state and the UI polling a queue.
- The new findings list has severity chips, ATT&CK links, and Add to baseline / Dismiss buttons.
- Tabs: History, Rules (with coverage and hit counts), Reports, Health, Settings.
- A shield `.ico` is generated with Pillow.
- **Acceptance:**
  - A GUI smoke test builds the window hidden, runs a fixture scan through the worker thread, checks the status text, and destroys the window.
  - An icon test checks the generated `.ico` has its sizes.

## M6. Install and uninstall
- `install.ps1` is per-user and supports `-WhatIf`. It sets up:
  - The venv and pinned requirements.
  - The icon and the default config.
  - The task "HomeSOC Scan" in the root folder: daily at 06:00 plus at logon, IgnoreNew, restart on failure 3 times at 1 minute, `pythonw -m homesoc scan --scheduled`.
  - Start menu and desktop shortcuts with the icon.
- `uninstall.ps1` supports `-WhatIf`. It removes the task, shortcuts, startup entries, app data (unless `-KeepData`) and the venv, and prints how to undo the admin steps. It never touches the shared keyring entry.
- **Acceptance:**
  - Static tests (PowerShell can't run in the build) check the scripts:
    - They support `-WhatIf` and contain no elevation.
    - The task settings and name are correct.
    - `-KeepData` exists.
    - No hardcoded user paths.

## M7. README and screenshots
- The README opens with a portfolio summary: what it does, why, the stack, how it's tested, screenshots with fake findings, and the ATT&CK mapping table.
- It then covers install, run, auto-start, uninstall and rollback, troubleshooting, the packages and why each is used, a comparison with Hayabusa and Chainsaw, and HUMAN-STEPS (ending with the hubwatch registration).
- Screenshots come from a demo run on a temp `HOMESOC_HOME` with fixture events, and each image is checked before commit.
- **Acceptance:**
  - The privacy grep (Gmail addresses, `C:\Users\`, private IPs, tailnet names) finds nothing real.
  - All tests pass.

## Stretch. Tray icon (only after M1 to M7 pass)
- A pystray icon colored by status, with Open, Run scan now and Quit. Tk stays on the main thread (see DECISIONS F5).
- **Acceptance:** A unit test of the status-to-color mapping and the menu wiring, without showing an icon.

## Finish
- Print done / not done / HUMAN-STEPS, then wait for PUBLISH.
