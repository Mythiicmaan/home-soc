# Decisions

Judgment calls made while building HomeSOC, and what the preflight research found.

## Preflight: flagged facts

### F1. CustomTkinter, Pillow and Tkinter on Python 3.14 (Windows)

- **Found:** Pillow 12.0.0 (2025-10-15) added official Python 3.14 support. Pillow 12.x and 13.x publish CPython 3.14 Windows wheels. Pillow 10.x has none and fails to build from source on Windows.
- **Found:** CustomTkinter's latest release is 5.2.2 (January 2024). It is pure Python (a `py3-none-any` wheel), so there is no 3.14 wheel problem. The project is quiet upstream, but it is the well-known option.
- **Found:** Tkinter ships with the python.org Windows installer (the "tcl/tk and IDLE" option, on by default).
- **Design:** Pin Pillow at 12 or later. A test imports `tkinter`, `customtkinter` and `PIL`, so a Python without Tk fails loudly instead of at first launch. See V1 for what pip resolved.

### F2. Event Log Readers and the Security log

- **Found:** The standard non-admin route is membership in the built-in **Event Log Readers** group (SID `S-1-5-32-573`). On Windows 10, the Security channel's default access list grants that SID read access (`(A;;0x1;;;S-1-5-32-573)`), but this comes from user-reported output, not a Microsoft table. One Microsoft Q&A thread reports membership not being enough on a managed (GPO) machine.
- **Found:** Group membership is read at sign-in, so the user must **sign out and back in** after being added.
- **Found:** An admin account doesn't help here. The app runs unelevated, and UAC filters the Administrators group out of that token. Event Log Readers is not filtered.
- **Design:** The app never assumes access. Every scan records each log as readable, unreadable or disabled, and rules that depend on an unreadable log show as Blind or Partial. HUMAN-STEPS gives the command, the sign-out, how to check it in the app, and a troubleshooting step (`wevtutil gl Security` should list `S-1-5-32-573`).

### F3. auditpol and Process Creation (4688) on Windows 10 Pro

- **Found:** Yes. Run `auditpol /set /subcategory:"Process Creation" /success:enable` (admin). For command lines, also turn on the "Include command line in process creation events" policy (registry value `ProcessCreationIncludeCmdLine_Enabled=1`), which Pro supports.
- **Design:** No MVP rule uses 4688, so it is **not** in HUMAN-STEPS. It adds a lot of events, and command lines can expose secrets to anyone who can read the Security log. It's listed as a possible future rule.

### F4. Scheduled-task and Defender event IDs, defaults, readability

- **Found:** `Microsoft-Windows-TaskScheduler/Operational` event **106** means "task registered" (task name and user). This log is **disabled by default**.
  - Enable (admin): `wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true`. Undo with `/e:false`.
- **Found:** Security event **4698** means "a scheduled task was created" and includes the task XML. It needs **Audit Other Object Access Events** turned on, which is off by default.
  - Enable (admin): `auditpol /set /subcategory:"Other Object Access Events" /success:enable`.
  - It also needs Security log read access.
- **Chosen:** Event **106** is the scheduled-task rule's source:
  - It takes one admin command and doesn't depend on Security access.
  - The app can see whether the channel is enabled, so its coverage report is honest. It could not verify an audit policy, because `auditpol /get` needs elevation.
  - 4698 remains a documented future option.
- **Found:** Defender **1116** means "malware detected" and **1117** means "action taken". Both are in `Microsoft-Windows-Windows Defender/Operational`. The rule uses 1116, as specified.
- **Not settled:** Whether a standard user can read the Defender channel. The app checks at runtime (the rule shows Blind if the channel is unreadable). Event Log Readers is the likely fix, and HUMAN-STEPS says how to check.
- **Found:** Since Windows 10 1809, **Logon** is audited for success and failure by default, so 4625 is written. The default for **User Account Management** (4720) was not confirmed. HUMAN-STEPS includes an `auditpol /get` check and the `/set` command in case it shows "No Auditing".
- **Found:** 1102 (Security log cleared) is always written. 104 (another log cleared) is in System, from provider `Microsoft-Windows-Eventlog`. Rules also match on provider, because event IDs are only unique per provider.

### F5. pystray alongside Tkinter

- **Found:** pystray's `run()` blocks. pystray's FAQ says calling it from a non-main thread is safe on Windows. Tkinter must stay on the main thread.
- **Design:** The tray icon runs in a daemon thread. Its menu callbacks only put work on a queue, which the Tk main loop polls with `after()`.

### F6. Hayabusa and Chainsaw (README comparison only, nothing downloaded)

- **Hayabusa** (Yamato Security): active. v4.1.0 was released 2026-09-13; v3.9.0 added MITRE ATT&CK v19. Written in Rust; runs Sigma and its own rules over EVTX.
- **Chainsaw** (WithSecure Labs): active, with v2.16.x releases in 2026. Written in Rust; runs Sigma and Chainsaw rules for hunting over EVTX and other artifacts.

Sources: [Pillow 12.0.0 notes](https://pillow.readthedocs.io/en/latest/releasenotes/12.0.0.html), [Pillow on PyPI](https://pypi.org/project/Pillow), [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter), [Event log security](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/set-event-log-security-locally-or-via-group-policy), [Q&A: Event Log Readers and Security](https://learn.microsoft.com/en-us/answers/questions/608154/does-the-built-inevent-log-readers-have-access-to), [Event log permissions](https://socprime.com/blog/windows-event-log-permissions-who-can-export-evtx/), [Task Scheduler event IDs](https://nxlog.co/news-and-blog/posts/windows-task-scheduler-event-ids/), [Audit Other Object Access Events](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-other-object-access-events), [Process creation auditing](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing), [Audit policy recommendations](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations), [Defender event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus), [pystray FAQ](https://pystray.readthedocs.io/en/latest/faq.html), [Hayabusa v4.1.0](https://newreleases.io/project/github/Yamato-Security/hayabusa/release/v4.1.0), [Chainsaw releases](https://www.github.com/WithSecureLabs/chainsaw/releases).

## Design decisions

- **D1. Three coverage states.** Each rule is **Active** (every source log readable and enabled), **Partial** (some) or **Blind** (none). Only Active rules count toward "N of 6 rules active".
  - The spec asked for Active/Blind. But the log-cleared rule reads System (104) and Security (1102), so without Security access it still half works.
  - Calling that rule Active would overstate coverage, and Blind would understate it.
  - Partial never produces a bare "All clear".
- **D2. Status uses all open findings**, meaning those not yet dismissed or baselined, not only the latest scan's.
  - Otherwise an unreviewed high-severity finding would quietly turn into "All clear" after the next quiet scan.
  - Email still goes out only for findings created by that scan.
- **D3. One task, one action: `homesoc scan --scheduled`.** Task Scheduler can't tell an action which trigger fired, so the CLI decides: a scheduled run scans only if no scan has finished since the most recent 06:00. That means:
  - The daily 06:00 run always scans.
  - At logon, a scan runs only if the daily one is overdue. This covers "last scan over 24 hours old".
  - There is no duplicate scan at logon after the morning scan has run.
  - A scheduled scan covers the time since the last scan started, plus 10 minutes of overlap, with a minimum of 24 hours and a maximum of 30 days. Deduplication makes the overlap harmless.
- **D4. Finding granularity.** A scan creates one finding per rule and fingerprint, with an event count.
  - Burst rules count every event in the sliding window, whether or not an earlier scan saw it. A burst only becomes a finding if it includes at least one event that no earlier finding claimed.
  - This way a burst split across two overlapping scans is still caught, and is never reported twice.
- **D5. Collector.** Each scan starts one PowerShell process, which runs `homesoc/collect.ps1` with `-ExecutionPolicy Bypass` (this process only).
  - Events come back as XML and are parsed in Python, because Get-WinEvent's property list has no field names.
  - The collector is never run during the build: it would read live logs, and the build shell blocks PowerShell. Tests mock it, and HUMAN-STEPS includes a first manual scan.
- **D6. Data folder override.** The `HOMESOC_HOME` environment variable overrides the data folder, for tests, demos and screenshots. The default is `%LOCALAPPDATA%\HomeSOC`.
- **D7. Scheduled task logon type is Interactive.** It runs only while you're signed in; a locked PC is fine. "Run whether logged on or not" (S4U) would lose access to Credential Manager, which the email password needs, and may need admin.
- **D8. Kept out of git:** `PROMPT.md` and `.claude/` are git-ignored, because they describe the author's local setup.
- **D9. Sender address in Settings.** The Settings tab also edits the sender address, because email can't work without it and hand-editing TOML is easy to get wrong.
- **D10. Commit trailer.** Commit messages end with the standard `Co-Authored-By: ... <noreply@anthropic.com>` trailer. That is a public bot address, not personal data.
- **D11. Application log.** No MVP rule reads the Application log, but its status is still checked so the Health tab can show it (the spec lists it under the collector).
- **D12. Displayed paths.** Paths shown in the app and reports use `%LOCALAPPDATA%`, `%TEMP%` or `%USERPROFILE%` instead of the real folder. This keeps the username out of screenshots and pasted reports.
