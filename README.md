# Windows-Security-Checks

A PowerShell script that checks the security posture of a Windows system and writes the result to a text report. It covers platform security, endpoint protection, access control and policy hardening, and it is built for Windows 11.

Created by Joe Shenouda (www.shenouda.nl)

![Windows-Security-Checks HTML dashboard with demo data](screenshot.png)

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
- With `-File`, pass one format at a time (`-Format Html`). To write several at once, use `-Command` so PowerShell parses the list: `pwsh -Command "& .\check.ps1 -Format Text,Html,Json"`.
- Want to preview the dashboard without admin rights or a real scan? Run `pwsh -ExecutionPolicy Bypass -File .\check.ps1 -Demo -OpenReport`.
- Always download the latest `check.ps1` from this repository before running it.

## Security score and reports (v2.0)

Every run ends with a **security score from 0 to 100** and a letter **grade (A-F)**, a score per category, and a prioritised **"Fix first"** list with a concrete remediation hint for each failing check.

- **HTML dashboard** (default): a single self-contained file with a score ring, category score bars, the fix-first list, filter buttons (All / Issues only), instant search over checks, messages and fixes, and a **Print / Save PDF** button.
- **Text report** (default): the classic plain-text report, now with the score header and a `Fix:` line for every non-good check.
- **JSON** (`-Format Json`): machine-readable output with `score`, `grade`, `rating`, `counts`, `categories` and a `checks` array (`category`, `name`, `status`, `message`, `remediation`).

Scores: Good = 1 point, Warning = 0.5, Bad = 0 (Error results are shown but not scored). Grade bands: A >= 90, B >= 80, C >= 70, D >= 60, F below.

## Options

| Parameter | What it does |
|---|---|
| `-OutputDir <path>` | Folder for the reports (default: current directory) |
| `-Format Text,Html,Json` | Which reports to write (default: `Text,Html`) |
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
