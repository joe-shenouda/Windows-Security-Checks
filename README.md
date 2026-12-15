# Windows-Security-Checks

A PowerShell script that checks the security posture of a Windows system and writes the result to a text report. It covers platform security, endpoint protection, access control and policy hardening, and it is built for Windows 11.

Created by Joe Shenouda (www.shenouda.nl)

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

## Support

If you would like to support this project, you can make a donation through PayPal:

[![Donate with PayPal](https://img.shields.io/badge/Donate-PayPal-blue)](https://www.paypal.com/donate/?business=P9L4Y9YQYEW3Y&no_recurring=0&currency_code=EUR)

Don't forget to give this repo a ✨ STAR!

## Disclaimer

This script is provided as-is and without warranty. Use at your own risk. The author is not responsible for any damages or losses caused by the use of this script.
