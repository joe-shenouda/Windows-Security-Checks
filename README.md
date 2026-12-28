# Windows-Security-Checks

Project page: [www.shenouda.nl/windows-security-checks](https://www.shenouda.nl/windows-security-checks/).

[![OpenSSF Scorecard](https://raw.githubusercontent.com/joe-shenouda/joe-shenouda/main/assets/badges/scorecard-Windows-Security-Checks.svg)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/Windows-Security-Checks)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/joe-shenouda/Windows-Security-Checks/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/joe-shenouda/Windows-Security-Checks/actions/workflows/validate.yml)
[![Live demo](https://img.shields.io/badge/Live%20demo-online-2ea44f?style=flat-square)](https://www.shenouda.nl/windows-security-checks/workbench/)
[![Donate with PayPal](https://img.shields.io/badge/Donate-PayPal-blue)](https://www.paypal.com/donate/?business=P9L4Y9YQYEW3Y&no_recurring=0&currency_code=EUR)

**v3.1 additions:** CIS, NIS2 and ISO 27001 control mappings, SARIF export, `-MergeReports` fleet report merging, and an interactive HTML hardening dashboard with the Fleet Posture & Baseline Drift Workbench.

**v3.0 additions:** local Administrators review, Defender exclusions, BitLocker recovery key protectors, AppLocker/WDAC status, TLS protocol settings and inbound firewall rule review, plus a status-distribution chart in the HTML report.

A PowerShell script that checks the security posture of a Windows system and writes the result to a text report. It covers platform security, endpoint protection, access control and policy hardening, and it is built for Windows 11.

Created by Joe Shenouda (www.shenouda.nl)

![Windows-Security-Checks Fleet Posture & Baseline Drift Workbench with a 3-host sample fleet](screenshot.png)

![Terminal demo: .\check.ps1 -Demo showing the posture score and upgraded dashboard, plus the offline fleet workbench](terminal-demo.gif)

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

### Option A: Windows exe (easiest)

1. Download `Windows-Security-Checks.exe` and `SHA256SUMS.txt` from the [latest tagged release](https://github.com/joe-shenouda/Windows-Security-Checks/releases/latest). Release assets come from the tagged commit; do not run copies from unknown mirrors.
2. Verify the SHA-256 (see below).
3. Run `Windows-Security-Checks.exe` from an **Administrator** terminal (or right-click -> Run as administrator). It runs the exact `check.ps1` from the tagged commit and accepts the same arguments; for example `.\Windows-Security-Checks.exe -Format Json` or `-Demo -NoPause`.
4. Follow the prompts.

The exe is built with PS2EXE from the tagged `check.ps1` and needs the built-in Windows PowerShell 5.1 runtime that ships with Windows 10/11. Builds are unsigned until code-signing certificate secrets are configured, so Windows SmartScreen may show an "Unknown publisher" warning; verify the SHA-256 first.

### Option B: PowerShell script (minor option)

1. Download `check.ps1` and `SHA256SUMS.txt` from the [latest tagged release](https://github.com/joe-shenouda/Windows-Security-Checks/releases/latest). Release assets come from the tagged commit; do not run copies from unknown mirrors.
2. Verify the hash and Authenticode signature before running elevated (see below).
3. Open PowerShell as an administrator, go to the download folder and run `.\check.ps1`.
4. Follow the prompts.

The script needs an elevated session, and it uses the Defender and SMB cmdlets, so run it on Windows 11 with the Defender client and the SMB server feature present.

## Verify before you run (elevated)

```powershell
# 1) SHA-256 must match the published SHA256SUMS.txt
(Get-FileHash .\Windows-Security-Checks.exe -Algorithm SHA256).Hash.ToLower()
(Get-FileHash .\check.ps1 -Algorithm SHA256).Hash.ToLower()

# 2) Authenticode signature (signed releases only; unsigned builds report NotSigned)
Get-AuthenticodeSignature .\check.ps1 | Format-List Status, StatusMessage, SignerCertificate

# 3) Fetch the published hash file for the latest tagged release
curl.exe -L -s https://github.com/joe-shenouda/Windows-Security-Checks/releases/latest/download/SHA256SUMS.txt
```

If the hash does not match, stop. If you are running a signed release, also require `Status : Valid`; the unsigned exe/PS1 assets published while certificate secrets are not configured report `NotSigned`, so verify the SHA-256 against the release first.

`-ExecutionPolicy Bypass` is not needed for a signed release. Reserve it for local development from source and never bypass execution policy for a script downloaded from the internet.

Notes from real use:

- Run it from an **Administrator** terminal (the title bar should say "Administrator: ..."); otherwise the script stops with "Administrator privileges are required".
- PowerShell 7 works: `pwsh -File .\check.ps1`. If you are on a preview build (for example PowerShell 7.6.0-preview) and a Defender or SMB cmdlet misbehaves, use Windows PowerShell 5.1: `powershell.exe -File .\check.ps1`.
- With `-File`, pass one format at a time (`-Format Html`). To write several at once, use `-Command`: `pwsh -Command "& .\check.ps1 -Format Text,Html,Json,Csv"`.
- Want to preview the dashboard without admin rights or a real scan? Run `pwsh -File .\check.ps1 -Demo -OpenReport`.
- Want to see what `-Fix` would change without touching the system? Run `.\check.ps1 -Fix -WhatIf` first.
- Always download `check.ps1` from the tagged releases page, never from an untagged branch snapshot or third-party mirror.

## Security score and reports (v2.0)

Every run ends with a **security score from 0 to 100** and a letter **grade (A-F)**, a score per category, and a prioritised **"Fix first"** list with a concrete remediation hint for each failing check.

- **HTML dashboard** (default): a single self-contained file with a score ring, category score bars, the fix-first list, severity pills (`All` / `Issues only` / `Bad` / `Warning`), compliance framework filter (`CIS` / `NIS2` / `ISO 27001`), instant search, **1-click Copy Fix**, **Download Fix Plan (`.ps1`)**, live **Compare Baseline JSON** drift diffing, and a **Print / Save PDF** button.
- **Fleet Posture & Baseline Drift Workbench** (`docs/fleet-workbench.html`): zero-upload browser studio to load multiple `SecurityReport_*.json` exports, score CIS/NIS2/ISO 27001 readiness across hosts, diff baseline snapshots, and export a fleet hardening `.ps1` plan.
- **Text report** (default): the classic plain-text report, now with the score header and a `Fix:` line for every non-good check.
- **JSON** (`-Format Json`): machine-readable output with `score`, `grade`, `rating`, `counts`, `categories`, `history` and a `checks` array (`category`, `name`, `status`, `message`, `remediation`, `controls`).
- **CSV** (`-Format Csv`): one row per check with `Category, Check, Status, Message, Remediation, CIS, NIS2, ISO27001` - ready for Excel or a ticketing import.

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

## Roadmap

- **Signed release builds:** publish Authenticode-signed releases once the signing certificate secrets are configured (the Signed Release workflow is intentionally gated today; releases published before the signing certificate is configured are unsigned).
- **Deeper Windows 11 checks:** add Credential Guard readiness, BitLocker recovery-key escrow and Defender ASR exclusion reviews.
- **Machine-readable output:** add `-Json` and `-Sarif` reports alongside the text report for dashboards and Code Scanning.
- **Posture drift tracking:** compare scans over time to flag regressions between checks.

## Support

If you would like to support this project, you can [make a donation through PayPal](https://www.paypal.com/donate/?business=P9L4Y9YQYEW3Y&no_recurring=0&currency_code=EUR).

Don't forget to give this repo a ✨ STAR!

## Disclaimer

This script is provided as-is and without warranty. Use at your own risk. The author is not responsible for any damages or losses caused by the use of this script.
