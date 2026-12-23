# HomeSOC

**A small, local security operations center for one Windows PC.** HomeSOC reads the PC's own event logs every morning, runs six detection rules mapped to MITRE ATT&CK, and shows the result in a desktop app: **All clear**, **Review** or **Action needed**. It emails you only when a scan finds something new.

![HomeSOC showing four fake findings in dark mode](docs/screenshots/overview-dark.png)

## Portfolio summary

**What it does**
- Every day at 06:00, and at sign-in if the morning scan was missed, a background task collects new events from the System, Security, Task Scheduler, Defender and Application logs.
- Six YAML rules look for things worth a second look on a home PC: a new service, a new scheduled task, password guessing, a new local account, a cleared event log, and malware found by Defender.
- Findings go into SQLite and a Markdown report per scan. You review them in the app: **Add to baseline** for known-good, or **Dismiss** for a one-off.
- Coverage is honest. If Windows hides a log from your account, the affected rules show as **Blind** or **Partial**, and the status never says a bare "All clear" while any rule is blind.

**Why.** Windows records most of what an attacker does on a PC, but nobody reads those logs at home. Enterprise SIEMs are too heavy for one desktop. HomeSOC is the smallest useful version of one: a few high-signal rules, no server and no listening ports, one email when something changes.

**Stack**
- Python 3.14
- CustomTkinter desktop app
- PowerShell collector using `Get-WinEvent` and `EventLogReader` (read-only)
- PyYAML rules
- SQLite
- Windows Task Scheduler
- `keyring` (Windows Credential Manager) for the SMTP password
- Pillow-drawn icon
- Optional pystray tray icon

**How it is tested**
- Over 100 pytest tests, all running on **fake events only**. The build never reads a live log.
- Every rule has hit and near-miss fixtures: wrong provider, wrong event ID, a field mismatch.
- A failed sign-in burst is checked just above and just below its threshold.
- Overlapping scans must give one finding and one email.
- A baselined fingerprint gives All clear, and a blind rule must show its coverage.
- The email logic runs against a mocked SMTP server, and a test checks that the password never reaches a log.
- A CLI smoke test runs `python -m homesoc scan --fixtures` in a subprocess with a timeout.
- A GUI smoke test builds the window hidden, runs a fixture scan on the worker thread, checks the status text, and destroys the window.
- The install scripts are checked statically: `-WhatIf` support, no elevation, the exact task settings.

### ATT&CK mapping

| Rule | Detects | Windows event | ATT&CK technique | Tactic | Severity |
|---|---|---|---|---|---|
| HSOC-001 | New service installed | System 7045 (Service Control Manager) | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) Create or Modify System Process: Windows Service | Persistence | Medium |
| HSOC-002 | Scheduled task registered | Microsoft-Windows-TaskScheduler/Operational 106 | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) Scheduled Task/Job: Scheduled Task | Persistence | Low |
| HSOC-003 | Burst of failed sign-ins (10 in 10 min, same account and source) | Security 4625 | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing | Credential Access | Medium |
| HSOC-004 | Local user account created | Security 4720 | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Account: Local Account | Persistence | High |
| HSOC-005 | Event log cleared | Security 1102, System 104 | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) Indicator Removal: Clear Windows Event Logs | Defense Evasion | High |
| HSOC-006 | Microsoft Defender detected malware | Windows Defender/Operational 1116 | [T1204.002](https://attack.mitre.org/techniques/T1204/002/) User Execution: Malicious File | Execution | High |

Out of the box, Windows lets a standard account run **2 of 6** rules (HSOC-001 and HSOC-006). Three one-time admin steps in [HUMAN-STEPS](#human-steps) bring it to **6 of 6**.

### Screenshots

All screenshots come from the built-in demo: fake events, a temporary data folder, and documentation-only IP addresses.

| Rules and ATT&CK coverage | Health: what each log can see |
|---|---|
| ![Rules tab](docs/screenshots/rules.png) | ![Health tab](docs/screenshots/health.png) |
| **A fresh PC: 2 of 6 rules active** | **Health tells you which step fixes it** |
| ![All clear with 2 of 6 rules active](docs/screenshots/coverage-overview.png) | ![Health tab listing blind rules](docs/screenshots/coverage-health.png) |
| **Markdown report per scan** | **Light theme** |
| ![Reports tab](docs/screenshots/reports.png) | ![Light theme](docs/screenshots/overview-light.png) |

## How it works

```
Task Scheduler "HomeSOC Scan"          Desktop app ("Run scan now")
  daily 06:00 + at sign-in                       |
        |                                        |
        v                                        v
  homesoc scan --scheduled  ----------->  scan engine (one at a time: file lock)
                                               |
     collect.ps1 (read-only) <-----------------+---> rules/*.yaml
                                               |
     dedupe (log, EventRecordID) -> detect -> baseline -> SQLite + Markdown report
                                               |
                                 new findings? -> one email (Gmail SMTP, STARTTLS)
```

- **Due logic.** The task has two triggers but one action. A scheduled run scans only if no scan has finished since the most recent 06:00. So the 06:00 run always scans, and a sign-in only scans when the morning scan was missed. Each scan looks back to the previous scan (at least 24 hours, at most 30 days), with 10 minutes of overlap. Deduplication makes the overlap harmless.
- **Dedupe.** Every event is claimed by `(log, EventRecordID)` per rule, so an event seen by two overlapping scans gives one finding and one email. Burst rules count the whole window, but only fire when at least one event in it is unclaimed.
- **Status.** The status counts every open finding, not just the latest scan's. A high-severity finding stays red until you review it.
- **Coverage.** Each scan records whether each log was readable, unreadable, disabled or missing. A rule is **Active** when all of its logs are readable, **Partial** when some are, and **Blind** when none are.
- **Privacy.** Data, reports, logs and `config.toml` live in `%LOCALAPPDATA%\HomeSOC`, never in the repo. The SMTP password is read from Windows Credential Manager through `keyring` and is never logged. Paths shown in the app and in reports are written as `%LOCALAPPDATA%` / `%TEMP%`. There is no server and no listening port.

Design decisions and the preflight research are in [DECISIONS.md](DECISIONS.md); the build plan is in [PLAN.md](PLAN.md).

## Install

Requirements:
- Windows 10 or 11.
- Python 3.14 from python.org, with the `py` launcher and the "tcl/tk" option (both on by default).
- No admin rights.

Open a normal PowerShell window (not "Run as administrator") in the repo folder. Preview the install first, then run it:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -WhatIf
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

`install.ps1` does five things, all for the current user only:
1. Creates `.venv` with `py -3.14 -m venv .venv`.
2. Installs the pinned packages from `requirements.txt`.
3. Generates the shield icon and a default `%LOCALAPPDATA%\HomeSOC\config.toml`.
4. Registers the Task Scheduler task **HomeSOC Scan** in the root folder:
   - Triggers: daily at 06:00, plus at your sign-in.
   - Runs as you, only while you are signed in, never elevated.
   - IgnoreNew if a scan is already running.
   - Restarts on failure 3 times, 1 minute apart.
   - Starts when available if the PC was off at 06:00.
5. Creates Start menu and desktop shortcuts. Add `-NoDesktopShortcut` to skip the desktop one.

It refuses to run elevated and never changes Windows security settings. Those steps are manual: see [HUMAN-STEPS](#human-steps).

## Run

- **The app:** Start menu → **HomeSOC**, or the desktop shortcut. It opens without a console window.
  - "Run scan now" scans the last 24 hours on a background thread.
  - Theme: the Dark/Light switch in the header.
  - The tabs:
    - **New findings**
    - **History**: every scan.
    - **Rules**: ATT&CK mapping, coverage and hit counts. Double-click a rule to open its ATT&CK page.
    - **Reports**
    - **Health**: log states, blind rules and how to fix them, the email and task checks.
    - **Settings**: email on/off, sender, recipient, theme, tray icon.
  - **Tray icon:** while the app is open, a shield in the status color sits in the notification area. Left-click it to bring the window forward; right-click for **Run scan now** and **Quit**. You can turn it off in Settings.
  - The open window picks up scans finished by the scheduled task within a minute.
- **Command line**, from the repo folder (`homesoc.cmd` runs the venv's Python):

  ```powershell
  .\homesoc.cmd scan --since 24h
  ```

  ```powershell
  .\homesoc.cmd status
  ```

  ```powershell
  .\homesoc.cmd baseline --since 7d
  ```

  `scan` options: `--since 24h|7d`, `--scheduled` (what the task runs), `--no-email`, `--fixtures DIR`.
  Exit codes:
  - 0: the scan ran, whether or not it found anything.
  - 1: the scan failed (details in the log).
  - 3: another scan is running. A `--scheduled` run exits 0 here, so Task Scheduler and hubwatch don't count it as a failure.
- **Demo with fake events** (no live logs, data in `%TEMP%\HomeSOC-demo`, never emails):

  ```powershell
  .\homesoc.cmd gui --fixtures tests\fixtures\demo
  ```

- **Tests:**

  ```powershell
  .venv\Scripts\python -m pip install -r requirements-dev.txt
  ```

  ```powershell
  .venv\Scripts\python -m pytest
  ```

- **Screenshots** (fake events, temporary data folder):

  ```powershell
  .venv\Scripts\python -m homesoc.gui.screenshots
  ```

## Auto-start

The scan runs on its own through the **HomeSOC Scan** task: daily at 06:00, and at sign-in when the morning scan was missed. The app doesn't need to be open. It reads the same database whenever you open it.

To also open the app at sign-in, copy the Start menu shortcut into your Startup folder:

```powershell
Copy-Item "$([Environment]::GetFolderPath('Programs'))\HomeSOC.lnk" ([Environment]::GetFolderPath('Startup'))
```

`uninstall.ps1` removes that copy too.

## Uninstall and rollback

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1 -WhatIf
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
```

`uninstall.ps1` removes:
- The **HomeSOC Scan** task.
- The Start menu, desktop and Startup shortcuts.
- `%LOCALAPPDATA%\HomeSOC` (history, baseline, reports, logs, config). Add `-KeepData` to keep it.
- `.venv`. Add `-KeepVenv` to keep it.

It never deletes the shared Credential Manager entry `homeapps-smtp`, because other apps use it. It does not undo the admin steps; it prints the commands instead. Run the ones you did in an admin PowerShell, then sign out and back in:

```powershell
net localgroup "Event Log Readers" $env:USERNAME /delete
```

```powershell
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:false
```

```powershell
auditpol /set /subcategory:"User Account Management" /success:disable
```

Run the last one only if you turned that auditing on yourself in HUMAN-STEPS step 5.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "2 of 6 rules active", Security shows **unreadable** | Your account can't read the Security log. Do HUMAN-STEPS step 3, then **sign out and back in**. Group membership only applies at sign-in. |
| Still unreadable after step 3 | In a normal PowerShell, `whoami /groups` should list `BUILTIN\Event Log Readers`. If it does, run `wevtutil gl Security` in an **admin** PowerShell and look for `S-1-5-32-573` in `channelAccess`. In a normal window that command says "Access is denied" even when HomeSOC can read the log. A work-managed PC may block access with Group Policy. |
| HSOC-002 **Blind**, Task Scheduler log **disabled** | Do HUMAN-STEPS step 4. Only tasks registered after that are recorded. |
| Defender log **unreadable** | The same Event Log Readers membership (step 3) usually fixes it. |
| HSOC-004 is Active but never fires | Account-management auditing may be off. Check with HUMAN-STEPS step 5. |
| Health says "Last email: not sent: no Credential Manager entry" | Do HUMAN-STEPS step 2. The sender address in Settings must match the entry's user name. |
| Health says "Last email: failed: ..." | Usually a Gmail app password problem. Gmail needs 2-Step Verification and an **app password**, not your normal password. |
| "A scan is already running" | Only one scan runs at a time (a file lock in the data folder). Wait for it, or check Task Scheduler for a stuck run. The task stops after 1 hour. |
| Scheduled task never runs | Task Scheduler → Task Scheduler Library → **HomeSOC Scan** → History. Or check the Health tab's task line. Re-run `install.ps1` if the repo folder moved. |
| Detailed logs | `%LOCALAPPDATA%\HomeSOC\logs\homesoc.log`. Add `-v` on the command line to also log to the console. |

## Packages

All are well-known PyPI packages, pinned in `requirements.txt` and installed from wheels. Nothing is downloaded at runtime, and there is no PyInstaller.

| Package | Why |
|---|---|
| `customtkinter` 6.0.0 | Modern dark/light widgets on top of Tkinter (which ships with Python) |
| `darkdetect`, `packaging` | CustomTkinter dependencies |
| `pillow` 13.0.0 | Draws the shield icon at every size, and takes screenshots for the README |
| `PyYAML` 6.0.5 | Reads the detection rules (`yaml.safe_load` only) |
| `keyring` 25.7.0 | Reads the SMTP password from Windows Credential Manager, so it never sits in a file |
| `jaraco.*`, `more-itertools`, `pywin32-ctypes` | keyring dependencies (`pywin32-ctypes` is its Windows Credential Manager bridge) |
| `pystray` 0.19.5, `six` | Optional tray icon colored by status |
| `pytest` 9.2.0 (+ `iniconfig`, `pluggy`, `Pygments`, `colorama`) | Tests only, in `requirements-dev.txt` |

## Compared with Hayabusa and Chainsaw

[Hayabusa](https://github.com/Yamato-Security/hayabusa) and [Chainsaw](https://github.com/WithSecureLabs/chainsaw) are excellent, actively maintained Rust tools. They run thousands of Sigma rules over EVTX files and are built for incident responders and threat hunters.

HomeSOC is something else: a small, always-on monitor for one home PC, for a non-specialist. The two tools solve different problems:

| | Hayabusa / Chainsaw | HomeSOC |
|---|---|---|
| Use | Hunt or triage, often on collected EVTX files | Daily unattended check of this PC |
| Rules | Thousands (Sigma + their own) | Six high-signal rules, each explained |
| Output | Timelines, CSV/JSON | Status light, findings to review, one email |
| Coverage | Assumes you can read the logs | Reports which rules are blind, and the exact fix |
| State | Stateless per run | Remembers what it has seen, baseline, dismissals |

If HomeSOC ever says "Action needed", Hayabusa is a good next tool for the deeper look.

## Project layout

```
homesoc/            Python package (python -m homesoc)
  collect.ps1       read-only event log collector
  gui/              CustomTkinter app, theme, screenshot tool
rules/              the six detection rules (YAML)
tests/              pytest suite; tests/fixtures holds fake events only
assets/             generated shield icon
docs/screenshots/   README images (fake events)
install.ps1         per-user install (-WhatIf)
uninstall.ps1       per-user uninstall (-WhatIf, -KeepData)
homesoc.cmd         command-line wrapper
LICENSE             MIT
```

## License

[MIT](LICENSE)

## HUMAN-STEPS

Things only you can do. Work through them in order after `install.ps1`. Steps 3 to 5 need an **admin** PowerShell: right-click PowerShell → "Run as administrator". Everything else runs in a normal window, in the repo folder.

**One-time admin steps at a glance**

| Step | Turns on | Sign-out needed |
|---|---|---|
| 3. Let HomeSOC read the Security log | HSOC-003, HSOC-004, and the Security half of HSOC-005 | Yes |
| 4. Turn on the Task Scheduler log | HSOC-002 | No |
| 5. Check account-creation auditing | Makes sure HSOC-004 has events to see | No |

### 1. Install

- [ ] Run `install.ps1 -WhatIf`, read the plan, then run `install.ps1` (see [Install](#install)).
- [ ] **Verify:** Task Scheduler shows **HomeSOC Scan** in the root of Task Scheduler Library, and the Start menu has **HomeSOC**.

### 2. Email alerts

HomeSOC uses the shared Credential Manager entry with service name **`homeapps-smtp`**. Its user name is the sender address, and its password is a Gmail **app password**.

- [ ] Check that the entry exists. Use your own sender address. This prints only `found` or `missing`, never the password:

  ```powershell
  .venv\Scripts\python -c "import keyring; print('found' if keyring.get_password('homeapps-smtp', 'you@example.com') else 'missing')"
  ```

- [ ] Only if it printed `missing`: create it. You type the app password at a hidden prompt:

  ```powershell
  .venv\Scripts\python -c "import keyring, getpass; keyring.set_password('homeapps-smtp', 'you@example.com', getpass.getpass('Gmail app password: '))"
  ```

- [ ] Open HomeSOC → **Settings**:
  - Email alerts: on (the default).
  - Sender: the same address as the entry.
  - Recipient: where alerts go.
  - Click **Save**.

  These settings are stored in `%LOCALAPPDATA%\HomeSOC\config.toml` under `[email]`. `smtp_host = "smtp.gmail.com"`, `smtp_port = 587` and `keyring_service = "homeapps-smtp"` are already set.
- [ ] **Verify:** the **Health** tab shows "Email alerts: on" and "Credential Manager entry: found".
- **Undo:** turn email off in Settings. Leave the shared entry alone, because other apps use it.

### 3. Let HomeSOC read the Security log

- **Why:** the Security log holds failed sign-ins (4625), new accounts (4720) and log clearing (1102). Windows only lets administrators and members of **Event Log Readers** read it. HomeSOC runs as you, never elevated, so your account needs that group.
- [ ] First, in a **normal** PowerShell, pause the scan task. Otherwise signing back in starts a scan before the baseline in step 6, and that scan's findings stay open and may send an email. Step 6 turns the task back on.

  ```powershell
  Disable-ScheduledTask -TaskName "HomeSOC Scan"
  ```

- [ ] In an **admin** PowerShell, run:

  ```powershell
  net localgroup "Event Log Readers" $env:USERNAME /add
  ```

  If you elevate with a different admin account, `$env:USERNAME` is that account. In that case, replace it with your own user name (run `whoami` in a normal window to see it).
- [ ] **Sign out and back in.** Required: group membership is read at sign-in.
- [ ] **Verify:**
  - In a normal PowerShell, `whoami /groups` lists `BUILTIN\Event Log Readers`.
  - In the same window, this shows one event's ID and time instead of an error. `Get-WinEvent -LogName Security` can fail here even when access works, so don't use it as the check.

    ```powershell
    try { (New-Object System.Diagnostics.Eventing.Reader.EventLogReader('Security')).ReadEvent() | Format-List LogName, Id, TimeCreated } catch { $_.Exception.Message }
    ```

  - Don't click **Run scan now** yet: step 6 baselines first. After step 6, the **Rules** tab shows HSOC-003, HSOC-004 and HSOC-005 as **Active**, and **Health** shows Security as `readable`.
- **Undo:** in an admin PowerShell, run the command below, then sign out and back in:

  ```powershell
  net localgroup "Event Log Readers" $env:USERNAME /delete
  ```

- If it still says unreadable, see [Troubleshooting](#troubleshooting).

### 4. Turn on the Task Scheduler log

- **Why:** new scheduled tasks (HSOC-002) are recorded as event 106 in `Microsoft-Windows-TaskScheduler/Operational`. Windows ships with that log turned off.
  - The alternative is Security event 4698, which needs an audit policy and Security access.
  - Turning on the log is one command, and HomeSOC can check that it worked.
- [ ] In an **admin** PowerShell, run:

  ```powershell
  wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true
  ```

- **Sign-out:** not needed.
- [ ] **Verify:**
  - `wevtutil gl Microsoft-Windows-TaskScheduler/Operational` shows `enabled: true`.
  - After step 6, the **Rules** tab shows HSOC-002 as **Active**.
  - Only tasks registered from now on are recorded.
- **Undo:** in an admin PowerShell, run:

  ```powershell
  wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:false
  ```

### 5. Check account-creation auditing

- **Why:** HSOC-004 needs Windows to write event 4720 when an account is created. That depends on the "User Account Management" audit policy, and HomeSOC can't read audit policy without admin rights. So the Rules tab shows HSOC-004 as Active as soon as the Security log is readable, even if Windows isn't writing the event.
- [ ] In an **admin** PowerShell, run:

  ```powershell
  auditpol /get /subcategory:"User Account Management"
  ```

  If it shows `Success` or `Success and Failure`, you're done.
- [ ] Only if it shows `No Auditing`, turn it on:

  ```powershell
  auditpol /set /subcategory:"User Account Management" /success:enable
  ```

- **Sign-out:** not needed.
- [ ] **Verify:** run the `/get` command again; it shows `Success`. Step 7 also tests this end to end.
- **Undo:** only if you turned it on here, run this in an admin PowerShell:

  ```powershell
  auditpol /set /subcategory:"User Account Management" /success:disable
  ```

### 6. Baseline what's already normal

- [ ] After steps 3 to 5 (so the Security log is included), run this in a normal PowerShell in the repo folder:

  ```powershell
  .\homesoc.cmd baseline --since 7d
  ```

  It scans the last 7 days and marks everything it finds as known-good, such as the services and tasks you already have, so the first daily scan isn't noisy. It sends no email. It prints how many items it added.
- [ ] **Verify:** the app shows a plain **All clear**, and **Rules active** says **6 of 6**. The status line only adds a count, like "2 of 6 rules active", when a rule can't fully see its logs. In that case, recheck steps 3 and 4.
- [ ] Open the **History** tab and check that you recognize each item marked "matched baseline". From now on, HomeSOC stays quiet about those.
- [ ] Turn the scan task back on (paused in step 3):

  ```powershell
  Enable-ScheduledTask -TaskName "HomeSOC Scan"
  ```
- **Undo:** baseline entries are stored in `%LOCALAPPDATA%\HomeSOC\homesoc.db`. To start over, run `uninstall.ps1` (without `-KeepData`), then `install.ps1`.

### 7. First live scan and an end-to-end test

This is the first time the PowerShell collector reads your real logs. The build only ever used fake events.

- [ ] In HomeSOC, click **Run scan now**. **Verify:** it finishes without "Last scan had a problem", and the **Health** tab lists each log as `readable` with an event count.
- [ ] Optional end-to-end test, covering detection, the status and the email. In an **admin** PowerShell, create a disabled test account with no password and delete it again:

  ```powershell
  New-LocalUser -Name "homesoc-test" -NoPassword -Disabled
  ```

  ```powershell
  Remove-LocalUser -Name "homesoc-test"
  ```

  Then click **Run scan now**. **Verify:**
  - The app shows **Action needed** with "Local user account created".
  - One email arrives with the subject "HomeSOC: Action needed - 1 new finding".
  - Then click **Dismiss** on the finding (not Add to baseline), and the app returns to All clear.

### 8. Register the scan task in hubwatch

- [ ] In a normal PowerShell, run:

  ```powershell
  hubwatch add homesoc --kind task --task "HomeSOC Scan"
  ```

- [ ] Then:

  ```powershell
  hubwatch check
  ```

  It should say **UP** once the task has run at least once. To run it now instead of waiting for 06:00: Task Scheduler → **HomeSOC Scan** → right-click → **Run**. If a scan already finished since 06:00, the run exits right away as "not due", which still counts as a successful run. If `hubwatch check` says DOWN, check the task's History tab and the last-run result.
