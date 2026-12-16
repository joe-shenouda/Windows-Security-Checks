# Windows-Security-Checks

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/joe-shenouda/Windows-Security-Checks/badge)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/Windows-Security-Checks)

**v3.0 additions:** local Administrators review, Defender exclusions, BitLocker recovery key protectors, AppLocker/WDAC status, TLS protocol settings and inbound firewall rule review, plus a status-distribution chart in the HTML report.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

[![CI](https://github.com/joe-shenouda/Windows-Security-Checks/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/joe-shenouda/Windows-Security-Checks/actions/workflows/validate.yml) [![Live demo](https://img.shields.io/badge/Live%20demo-online-2ea44f?style=flat-square)](https://joe-shenouda.github.io/Windows-Security-Checks/)

A PowerShell script that checks the security posture of a Windows system and writes the result to a text report. It covers platform security, endpoint protection, access control and policy hardening, and it is built for Windows 11.

Created by Joe Shenouda (www.shenouda.nl)

![Windows-Security-Checks HTML dashboard with demo data](screenshot.png)

![Terminal demo: .\check.ps1 -Demo](terminal-demo.gif)

## What it checks

**Core platform security**

- Secure Boot, and whether the firmware is trusted.
- Memory integrity (virtualization-based security) and whether it can be enforced on UEFI firmware.
- Credential Guard, and LSA protection as a partial mitigation.
- TPM 2.0 presence, readiness and activation.
- BitLocker encryption on the system drive.
- User Account Control, including the secure desktop prompt.

**Protection**

- Windows Defender antivirus status.
- Defender hardening: tamper protection, potentially unwanted application blocking, network protection, cloud protection and signature age.
- Attack Surface Reduction rules, with the critical rules called out individually.
- Controlled Folder Access, the ransomware protection for protected folders.
- Windows Firewall, per profile.
- Windows Update: service state, automatic update policy and the number of pending updates through the update COM API.

**Access control**

- The Guest account.
- Non-administrative network shares.
- Remote Desktop: Network Level Authentication, the RDP-TLS security layer, minimum encryption level and the listening port.
- LAPS: Windows LAPS with encryption required, and detection of the legacy AdmPwd module.
- Windows Hello for Business.

**Policy and hardening**

- PowerShell execution policy, including any effective Bypass or Unrestricted policy.
- SMBv1.
- SMB signing and encryption on both the client and the server.
- Audit policy for Logon/Logoff events.

Each check reports one of four results: Good, Bad, Warning or Error. The script also writes a full report to a timestamped text file.

## Usage

1. Save the script as a PowerShell file (e.g. check.ps1).
2. Open PowerShell as an administrator.
3. Navigate to the directory where the script is saved.
4. Run the script using the command `PowerShell.exe -ExecutionPolicy Bypass -File "C:\path\to\check.ps1"`.
5. Follow the prompts.

The script needs an elevated session, and it uses the Defender and SMB cmdlets, so run it on Windows 11 with the Defender client and the SMB server feature present.

## Running it from an elevated PowerShell (and fixing the "not digitally signed" error)

In PowerShell, a script in the current folder must be prefixed with `.\`. Typing `check.ps1` on its own gives *"not recognized as a name of a cmdlet"*:

```powershell
.\check.ps1
```

If Windows still refuses to run it with:

> .\check.ps1: File C:\temp\check.ps1 cannot be loaded. The file C:\temp\check.ps1 is not digitally signed. You cannot run this script on the current system.

that is the Windows execution policy protecting the machine from unsigned scripts, not a bug in the script. Allow it for this PowerShell session only (nothing is changed permanently, closing the window resets it):

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\check.ps1
```

Or run it in one shot without touching the session:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\check.ps1
# PowerShell 7:
pwsh -ExecutionPolicy Bypass -File .\check.ps1
```

Notes from real use:

- Run it from an **Administrator** terminal (the title bar should say "Administrator: ..."); otherwise the script stops with "Administrator privileges are required".
- PowerShell 7 works. If you are on a preview build (for example PowerShell 7.6.0-preview) and a Defender or SMB cmdlet misbehaves, run it with Windows PowerShell 5.1 using the `powershell.exe -ExecutionPolicy Bypass -File` line above.
- With `-File`, pass one format at a time (`-Format Html`). To write several at once, use `-Command` so PowerShell parses the list: `pwsh -Command "& .\check.ps1 -Format Text,Html,Json,Csv"`.
- Want to preview the dashboard without admin rights or a real scan? Run `pwsh -ExecutionPolicy Bypass -File .\check.ps1 -Demo -OpenReport`.
- Want to see what `-Fix` would change without touching the system? Run `.\check.ps1 -Fix -WhatIf` first.
- Always download the latest `check.ps1` from this repository before running it.

## Security score and reports (v2.0)

Every run ends with a **security score from 0 to 100** and a letter **grade (A-F)**, a score per category, and a prioritised **"Fix first"** list with a concrete remediation hint for each failing check.

- **HTML dashboard** (default): a single self-contained file with a score ring, category score bars, the fix-first list, filter buttons (All / Issues only), instant search over checks, messages and fixes, and a **Print / Save PDF** button.
- **Text report** (default): the classic plain-text report, now with the score header and a `Fix:` line for every non-good check.
- **JSON** (`-Format Json`): machine-readable output with `score`, `grade`, `rating`, `counts`, `categories`, `history` and a `checks` array (`category`, `name`, `status`, `message`, `remediation`).
- **CSV** (`-Format Csv`): one row per check with `Category, Check, Status, Message, Remediation` - ready for Excel or a ticketing import.

Scores: Good = 1 point, Warning = 0.5, Bad = 0 (Error results are shown but not scored). Grade bands: A >= 90, B >= 80, C >= 70, D >= 60, F below.

## Scan history and changes

Every run looks for the newest earlier `SecurityReport_*.json` in the same `-OutputDir` and compares the two scans. The result is a `history` block in the JSON, a short changes section in the text report and a **Changes since previous scan** card in the HTML dashboard:

- `newIssues` - checks that are not Good now and were Good (or not present) last time, with the previous status.
- `resolved` - checks that were not Good last time and are Good now.
- `stillOpen` - checks that remain not Good; `scoreDelta` is the score change.

The first run in an empty folder says it is the baseline. Keep the JSON files in the same folder (the default name already includes a timestamp) to get a change report on every later run.

## Safe remediation with -Fix

`-Fix` applies only conservative, reversible-by-policy fixes for findings that are currently not Good, and prints what it changed. It never runs in `-Demo` mode.

| Check | Action |
|---|---|
| SMBv1 | `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart` |
| SMB Signing and Encryption | `Set-SmbServerConfiguration` / `Set-SmbClientConfiguration`: require signing, enable SMB encryption |
| Controlled Folder Access | `Set-MpPreference -EnableControlledFolderAccess Enabled` |
| Windows Defender (enhanced) | `Set-MpPreference`: PUA protection enabled, advanced cloud protection, network protection enabled |
| Remote Desktop (RDP) | Registry `UserAuthentication = 1` (require NLA) and `MinEncryptionLevel = 3` (High) |

Checks that need firmware, policy, a reboot or user choices (Secure Boot, Memory Integrity, Credential Guard, BitLocker, LAPS, Windows Hello, Windows Update, execution policy, ASR rules) are intentionally left to the remediation hint so the script never makes sweeping changes for you. Because the script is an advanced function (`SupportsShouldProcess`), `-Fix -WhatIf` previews every action, and the JSON/HTML/text reports are still written.

## Tests and CI

The `Validate` workflow (`.github/workflows/validate.yml`) runs on Windows on every push: PSScriptAnalyzer (warnings and errors, excluding the intentional `Write-Host` console output) and the Pester suite in `tests/Windows-Security-Checks.Tests.ps1`. The tests run `check.ps1 -Demo` and verify that all four report formats are written, that the JSON model has 21 checks and 4 categories, that the CSV has one row per check, that a second run records a history diff, and that `-Fix` stays disabled in demo mode.

```powershell
Invoke-Pester -Path .\tests
```

## Options

| Parameter | What it does |
|---|---|
| `-OutputDir <path>` | Folder for the reports (default: current directory) |
| `-Format Text,Html,Json,Csv` | Which reports to write (default: `Text,Html`) |
| `-Fix` | Apply the safe fixes listed above to items that are currently not Good |
| `-WhatIf` | With `-Fix`: preview each remediation action without changing anything (reports are still written) |
| `-OpenReport` | Open the generated HTML report in your browser |
| `-NoPause` | Do not wait for Enter at the end (for scheduled tasks) |
| `-Demo` | Generate a sample report from built-in demo data - no system checks, no admin rights needed |

Example:

```powershell
.\check.ps1 -OutputDir C:\Reports -Format Text,Html,Json -OpenReport
.\check.ps1 -Demo -OpenReport     # preview the dashboard on any machine
```

## Support



If you would like to support this project, you can make a donation through PayPal:

[![Donate with PayPal](https://img.shields.io/badge/Donate-PayPal-blue)](https://www.paypal.com/donate/?business=P9L4Y9YQYEW3Y&no_recurring=0&currency_code=EUR)

Don't forget to give this repo a ✨ STAR!

## Disclaimer

This script is provided as-is and without warranty. Use at your own risk. The author is not responsible for any damages or losses caused by the use of this script.
