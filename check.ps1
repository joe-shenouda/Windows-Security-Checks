# Windows-Security-Checks
# Security posture checks for Windows 11.
# Run from an elevated PowerShell session.
#
# Usage examples:
#   .\check.ps1
#   .\check.ps1 -OutputDir C:\Reports -Format Text,Html,Json,Csv -OpenReport
#   .\check.ps1 -Demo            # generate a sample report without touching the system (no admin needed)
#   .\check.ps1 -Fix -WhatIf      # preview the safe remediation actions without changing anything
#   .\check.ps1 -Fix              # apply the safe fixes: disable SMBv1, require SMB signing/encryption,
#                                 # enable Controlled Folder Access and Defender network/PUA protection, require RDP NLA

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Demo,
    [string]$OutputDir = ".",
    [ValidateSet('Text', 'Html', 'Json', 'Csv', 'Sarif')]
    [string[]]$Format = @('Text', 'Html'),
    [switch]$OpenReport,
    [switch]$Fix,
    [switch]$NoPause,
    [string]$MergeReports
)

# --- Administrator check ---

if (-not $Demo -and -not $MergeReports) {
    if (-NOT ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host "Administrator privileges are required for this script. Please run the script as an Administrator." -ForegroundColor Red
        if (-not $NoPause) { Read-Host "Press Enter to exit..." }
        exit
    }
}

# --- Helpers ---

function New-SecurityCheck {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The helper builds an in-memory report object only; it does not change system state.')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$CheckName,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Good', 'Bad', 'Warning', 'Error')]
        [string]$Status,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    return [PSCustomObject]@{
        CheckName = $CheckName
        Status    = $Status
        Message   = $Message
    }
}

function Get-RegistryValue {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    try {
        return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name
    } catch {
        return $null
    }
}

function Test-RegistryKey {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    return (Test-Path -Path $Path)
}

# --- Platform security ---

function Get-SecureBootStatus {
    try {
        $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop
        if ($secureBoot) {
            return New-SecurityCheck -CheckName 'Secure Boot' -Status 'Good' -Message 'Secure Boot is enabled and the firmware is trusted.'
        }

        return New-SecurityCheck -CheckName 'Secure Boot' -Status 'Bad' -Message 'Secure Boot is disabled.'
    } catch {
        return New-SecurityCheck -CheckName 'Secure Boot' -Status 'Warning' -Message "Could not retrieve Secure Boot status. Error: $($_.Exception.Message)"
    }
}

function Get-MemoryIntegrityStatus {
    try {
        $hvcIValue = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name 'Enabled'
        $lsaValue = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\Lsa' -Name 'Enabled'
        $firmwareEnabled = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Virtualization\FirmwareEnabled' -Name 'FirmwareEnabled'

        if ($null -eq $hvcIValue) {
            return New-SecurityCheck -CheckName 'Memory Integrity (VBS)' -Status 'Warning' -Message 'Virtualization-based security is not configured on this machine.'
        }

        $hvcIEnabled = ($hvcIValue -eq 1)
        $lsaEnabled = ($lsaValue -eq 1)
        $uefi = ($firmwareEnabled -eq 1)

        if ($hvcIEnabled -and -not $uefi) {
            return New-SecurityCheck -CheckName 'Memory Integrity (VBS)' -Status 'Bad' -Message 'Memory integrity is enabled but the firmware is not UEFI capable, so it cannot be enforced.'
        }

        if ($hvcIEnabled) {
            $lsaText = if ($lsaEnabled) { 'Credential Guard is running alongside it.' } else { 'Credential Guard is not enabled.' }
            return New-SecurityCheck -CheckName 'Memory Integrity (VBS)' -Status 'Good' -Message "Memory integrity is enabled and running on UEFI firmware. $lsaText"
        }

        return New-SecurityCheck -CheckName 'Memory Integrity (VBS)' -Status 'Bad' -Message 'Memory integrity is not enabled. Enable it in Windows Security > Device performance > Core isolation.'
    } catch {
        return New-SecurityCheck -CheckName 'Memory Integrity (VBS)' -Status 'Error' -Message "Could not retrieve memory integrity status. Error: $($_.Exception.Message)"
    }
}

function Get-CredentialGuardStatus {
    try {
        $cgValue = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\EnableCredentialGuard' -Name 'EnableCredentialGuard'
        $lsaProtection = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPL'
        $lsaBootProtection = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPLBoot'

        if ($cgValue -eq 1) {
            return New-SecurityCheck -CheckName 'Credential Guard' -Status 'Good' -Message 'Credential Guard is enabled and locked.'
        }

        if ($lsaProtection -eq 1 -or $lsaBootProtection -eq 1) {
            return New-SecurityCheck -CheckName 'Credential Guard' -Status 'Warning' -Message 'LSA protection is enabled but Credential Guard is not configured. Enable it with the Windows Security > Credential Guard policy.'
        }

        return New-SecurityCheck -CheckName 'Credential Guard' -Status 'Bad' -Message 'Credential Guard is not enabled.'
    } catch {
        return New-SecurityCheck -CheckName 'Credential Guard' -Status 'Error' -Message "Could not retrieve Credential Guard status. Error: $($_.Exception.Message)"
    }
}

function Get-TpmStatus {
    try {
        $tpm = Get-Tpm -ErrorAction Stop

        if (-not $tpm.TpmPresent) {
            return New-SecurityCheck -CheckName 'TPM' -Status 'Bad' -Message 'No TPM is present on this machine. Windows 11 requires a TPM 2.0 device.'
        }

        if (-not $tpm.TpmReady) {
            return New-SecurityCheck -CheckName 'TPM' -Status 'Bad' -Message 'The TPM is present but not ready. The owner usually needs to clear the TPM and reboot.'
        }

        $manufacturer = (([string]$tpm.ManufacturerVersion) -replace "\0", "").Trim()
        $spec = [string]$tpm.SpecVersion

        $isVersionTwo = $true
        if ($spec -and $spec -notmatch '^2\.') {
            $isVersionTwo = $false
        } elseif (-not $spec -and (([string]$tpm.ManufacturerId) -eq 'id:00001000' -or $manufacturer -match '^1\.2')) {
            $isVersionTwo = $false
        }

        if (-not $tpm.TpmEnabled -or -not $tpm.TpmActivated) {
            return New-SecurityCheck -CheckName 'TPM' -Status 'Warning' -Message "The TPM is present and ready but not fully activated (enabled: $($tpm.TpmEnabled), activated: $($tpm.TpmActivated))."
        }

        if (-not $isVersionTwo) {
            return New-SecurityCheck -CheckName 'TPM' -Status 'Bad' -Message "The TPM does not report spec version 2.0 (spec: '$spec', manufacturer version: '$manufacturer'). Windows 11 requires TPM 2.0."
        }

        return New-SecurityCheck -CheckName 'TPM' -Status 'Good' -Message "TPM 2.0 is present, ready and activated (firmware $manufacturer)."
    } catch {
        return New-SecurityCheck -CheckName 'TPM' -Status 'Warning' -Message "Could not retrieve TPM status. Error: $($_.Exception.Message)"
    }
}

function Get-BitLockerStatus {
    try {
        $systemDrive = $env:SystemDrive
        $bitlockerVolume = Get-BitLockerVolume -MountPoint $systemDrive -ErrorAction Stop

        if ($bitlockerVolume.VolumeStatus -eq 'FullyEncrypted') {
            return New-SecurityCheck -CheckName 'BitLocker' -Status 'Good' -Message "BitLocker is enabled and the system drive ($systemDrive) is fully encrypted."
        }

        return New-SecurityCheck -CheckName 'BitLocker' -Status 'Bad' -Message "BitLocker is not fully encrypted on the system drive ($systemDrive). Status: $($bitlockerVolume.VolumeStatus)"
    } catch {
        return New-SecurityCheck -CheckName 'BitLocker' -Status 'Bad' -Message "BitLocker is not enabled or the system drive ($env:SystemDrive) is not encrypted. Error: $($_.Exception.Message)"
    }
}

function Get-UACStatus {
    try {
        $uacValue = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'ConsentPromptBehaviorAdmin'

        switch ($uacValue) {
            2 {
                return New-SecurityCheck -CheckName 'User Account Control (UAC)' -Status 'Good' -Message "UAC is set to 'Prompt for consent on the secure desktop'."
            }
            5 {
                return New-SecurityCheck -CheckName 'User Account Control (UAC)' -Status 'Good' -Message "UAC is set to 'Prompt for consent'."
            }
            0 {
                return New-SecurityCheck -CheckName 'User Account Control (UAC)' -Status 'Bad' -Message 'UAC is disabled.'
            }
            default {
                return New-SecurityCheck -CheckName 'User Account Control (UAC)' -Status 'Warning' -Message "UAC has an unknown or non-standard setting (Value: $uacValue)."
            }
        }
    } catch {
        return New-SecurityCheck -CheckName 'User Account Control (UAC)' -Status 'Error' -Message "Could not retrieve UAC status. Error: $($_.Exception.Message)"
    }
}

# --- Protection ---

function Get-DefenderStatus {
    try {
        $defenderStatus = Get-MpComputerStatus -ErrorAction Stop

        if (-not $defenderStatus.AntivirusEnabled) {
            return New-SecurityCheck -CheckName 'Windows Defender' -Status 'Bad' -Message 'Windows Defender is not enabled or not running.'
        }

        return New-SecurityCheck -CheckName 'Windows Defender' -Status 'Good' -Message 'Windows Defender is enabled and running.'
    } catch {
        return New-SecurityCheck -CheckName 'Windows Defender' -Status 'Error' -Message "Could not retrieve Windows Defender status. Error: $($_.Exception.Message)"
    }
}

function Get-DefenderEnhancedStatus {
    try {
        $preference = Get-MpPreference -ErrorAction Stop
        $computerStatus = Get-MpComputerStatus -ErrorAction Stop
        $tamperProtected = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features\TamperProtection' -Name 'IsTamperProtected'

        $findings = @()

        if ($tamperProtected -ne 1) {
            $findings += 'tamper protection is off'
        }

        if ($preference.PUAProtection -ne 1) {
            $findings += 'potentially unwanted application blocking is off'
        }

        if ($preference.EnableNetworkProtection -ne 1) {
            $findings += 'network protection is not in audit mode'
        }

        if ($preference.MAPSReporting -ne 2) {
            $findings += 'cloud protection is not set to advanced'
        }

        $signatureAge = $computerStatus.AntivirusSignatureAge
        if ($signatureAge -gt 3) {
            $findings += "the last signature update is $signatureAge days old"
        }

        if ($findings.Count -eq 0) {
            return New-SecurityCheck -CheckName 'Windows Defender (enhanced)' -Status 'Good' -Message 'Tamper protection, PUA blocking, network protection, cloud protection and signature age are all configured.'
        }

        $status = if ($tamperProtected -ne 1 -or $preference.PUAProtection -ne 1) { 'Bad' } else { 'Warning' }
        return New-SecurityCheck -CheckName 'Windows Defender (enhanced)' -Status $status -Message ("Findings: " + ($findings -join '; ') + '.')
    } catch {
        return New-SecurityCheck -CheckName 'Windows Defender (enhanced)' -Status 'Error' -Message "Could not retrieve enhanced Defender status. Error: $($_.Exception.Message)"
    }
}

function Get-ASRStatus {
    try {
        $preference = Get-MpPreference -ErrorAction Stop
        $rules = $preference.AttackSurfaceReductionRules_Actions

        if ($null -eq $rules -or $rules.PSObject.Properties.Count -eq 0) {
            return New-SecurityCheck -CheckName 'Attack Surface Reduction (ASR)' -Status 'Bad' -Message 'No Attack Surface Reduction rules are configured.'
        }

        $enabled = 0
        foreach ($rule in $rules.PSObject.Properties) {
            if ($rule.Value -eq 1 -or $rule.Value -eq 2) {
                $enabled++
            }
        }

        $criticalRules = @(
            @{ Name = 'Block credential stealing from the Windows credential manager'; Id = '9D27537C-0D00-4EB9-9E65-3F33A70D9F33' },
            @{ Name = 'Block Office applications from creating child processes'; Id = '3B576869-A4EC-4529-8531-B64A238FB292' },
            @{ Name = 'Block executable content from email client and webmail'; Id = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE65C04' },
            @{ Name = 'Block all Office applications from creating child processes'; Id = 'D4E9400D-5B8A-4C0A-BE4C-6C7C8B5F4E1B' }
        )

        $missing = @()
        foreach ($rule in $criticalRules) {
            $configured = $false
            foreach ($property in $rules.PSObject.Properties) {
                if ($property.Name -like "*$($rule.Id)*" -and ($property.Value -eq 1 -or $property.Value -eq 2)) {
                    $configured = $true
                    break
                }
            }

            if (-not $configured) {
                $missing += $rule.Name
            }
        }

        if ($missing.Count -gt 0) {
            return New-SecurityCheck -CheckName 'Attack Surface Reduction (ASR)' -Status 'Warning' -Message ("$enabled rules are configured, but these are not: " + ($missing -join '; ') + '.')
        }

        if ($enabled -lt 10) {
            return New-SecurityCheck -CheckName 'Attack Surface Reduction (ASR)' -Status 'Warning' -Message "$enabled rules are configured. Enable all 15 rules for full coverage."
        }

        return New-SecurityCheck -CheckName 'Attack Surface Reduction (ASR)' -Status 'Good' -Message "$enabled Attack Surface Reduction rules are configured."
    } catch {
        return New-SecurityCheck -CheckName 'Attack Surface Reduction (ASR)' -Status 'Error' -Message "Could not retrieve Attack Surface Reduction status. Error: $($_.Exception.Message)"
    }
}

function Get-ControlledFolderAccessStatus {
    try {
        $preference = Get-MpPreference -ErrorAction Stop
        $state = $preference.EnableControlledFolderAccess

        if ($state -eq 1) {
            return New-SecurityCheck -CheckName 'Controlled Folder Access' -Status 'Good' -Message 'Controlled Folder Access is enabled and blocking writes to protected folders.'
        }

        if ($state -eq 2) {
            return New-SecurityCheck -CheckName 'Controlled Folder Access' -Status 'Warning' -Message 'Controlled Folder Access is enabled in audit mode only, so nothing is blocked yet.'
        }

        return New-SecurityCheck -CheckName 'Controlled Folder Access' -Status 'Bad' -Message 'Controlled Folder Access is disabled.'
    } catch {
        return New-SecurityCheck -CheckName 'Controlled Folder Access' -Status 'Error' -Message "Could not retrieve Controlled Folder Access status. Error: $($_.Exception.Message)"
    }
}

function Get-FirewallStatus {
    try {
        $firewallProfiles = Get-NetFirewallProfile | Select-Object Name, Enabled
        $messages = @()
        $allEnabled = $true

        foreach ($firewallProfile in $firewallProfiles) {
            if ($firewallProfile.Enabled) {
                $messages += "  - $($firewallProfile.Name) Firewall: Enabled"
            } else {
                $messages += "  - $($firewallProfile.Name) Firewall: Disabled"
                $allEnabled = $false
            }
        }

        $status = if ($allEnabled) { 'Good' } else { 'Bad' }
        return New-SecurityCheck -CheckName 'Firewall' -Status $status -Message ("Windows Firewall status:" + [Environment]::NewLine + ($messages -join [Environment]::NewLine))
    } catch {
        return New-SecurityCheck -CheckName 'Firewall' -Status 'Error' -Message "Could not retrieve Firewall status. Error: $($_.Exception.Message)"
    }
}

function Get-WindowsUpdateStatus {
    try {
        $service = Get-Service -Name 'wuauserv' -ErrorAction Stop
        $auValue = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update' -Name 'AUOptions'

        $pending = $null
        try {
            $updateSession = New-Object -ComObject Microsoft.Update.Session
            $updateSearcher = $updateSession.CreateUpdateSearcher()
            $updateResult = $updateSearcher.Search("IsInstalled=0 and Type='Software'")
            $pending = $updateResult.Updates.Count
        } catch {
            $pending = $null
        }

        $message = "The Windows Update service is $($service.Status)."

        switch ($auValue) {
            4 {
                $message += ' Automatic updates download and install without prompting.'
            }
            3 {
                $message += ' Automatic updates download and notify for install.'
            }
            2 {
                $message += ' Automatic updates notify for download and for install.'
            }
            1 {
                $message += ' Automatic updates are disabled.'
            }
            default {
                $message += " Automatic updates have an unknown setting (Value: $auValue)."
            }
        }

        if ($null -ne $pending) {
            $message += " $pending update(s) are pending installation."
        }

        if ($service.Status -ne 'Running') {
            return New-SecurityCheck -CheckName 'Windows Update' -Status 'Bad' -Message $message
        }

        if ($auValue -eq 1) {
            return New-SecurityCheck -CheckName 'Windows Update' -Status 'Bad' -Message $message
        }

        if ($null -ne $pending -and $pending -gt 0) {
            return New-SecurityCheck -CheckName 'Windows Update' -Status 'Warning' -Message $message
        }

        return New-SecurityCheck -CheckName 'Windows Update' -Status 'Good' -Message $message
    } catch {
        return New-SecurityCheck -CheckName 'Windows Update' -Status 'Error' -Message "Could not retrieve Windows Update status. Error: $($_.Exception.Message)"
    }
}

# --- Access control ---

function Get-GuestAccountStatus {
    try {
        $guest = Get-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue

        if (-not $guest) {
            return New-SecurityCheck -CheckName 'Guest Account' -Status 'Good' -Message 'The built-in Guest account is not present on this machine.'
        }

        if ($guest.Enabled) {
            return New-SecurityCheck -CheckName 'Guest Account' -Status 'Bad' -Message 'The Guest account is enabled. Disable it unless it is required.'
        }

        return New-SecurityCheck -CheckName 'Guest Account' -Status 'Good' -Message 'The Guest account is disabled.'
    } catch {
        return New-SecurityCheck -CheckName 'Guest Account' -Status 'Error' -Message "Could not verify the Guest account. Error: $($_.Exception.Message)"
    }
}

function Get-NetworkSharingStatus {
    try {
        $serverSvc = Get-Service -Name 'LanmanServer' -ErrorAction SilentlyContinue
        if ($serverSvc -and $serverSvc.Status -ne 'Running') {
            return New-SecurityCheck -CheckName 'Network Sharing' -Status 'Good' -Message 'The Server service (LanmanServer) is not running, so no SMB shares are exposed.'
        }

        $smbShare = Get-SmbShare -ErrorAction Stop | Where-Object { -not $_.Special }

        if ($smbShare) {
            $shareNames = ($smbShare | ForEach-Object { $_.Name }) -join ', '
            return New-SecurityCheck -CheckName 'Network Sharing' -Status 'Bad' -Message "Non-administrative shares are present: $shareNames. Remove them or restrict them with share permissions."
        }

        return New-SecurityCheck -CheckName 'Network Sharing' -Status 'Good' -Message 'No non-administrative shares were found.'
    } catch {
        return New-SecurityCheck -CheckName 'Network Sharing' -Status 'Error' -Message "Could not retrieve Network Sharing status. Error: $($_.Exception.Message)"
    }
}

function Get-RDPStatus {
    try {
        $rdpTcp = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop
        $nla = $rdpTcp.UserAuthentication
        $securityLayer = $rdpTcp.SecurityLayer
        $minEncryption = $rdpTcp.MinEncryptionLevel
        $portNumber = $rdpTcp.PortNumber

        $findings = @()

        if ($nla -eq 0) {
            $findings += 'Network Level Authentication is not required'
        }

        if ($securityLayer -ne 2) {
            $findings += "the security layer is not RDP-TLS (Value: $securityLayer)"
        }

        if ($minEncryption -lt 3) {
            $findings += "the minimum encryption level is below high (Value: $minEncryption)"
        }

        if ($portNumber -and $portNumber -ne 3389) {
            $findings += "the service listens on the non-standard port $portNumber"
        }

        $message = "Remote Desktop is enabled on port $portNumber."
        if ($findings.Count -gt 0) {
            $message += ' Findings: ' + ($findings -join '; ') + '.'
            return New-SecurityCheck -CheckName 'Remote Desktop (RDP)' -Status 'Bad' -Message $message
        }

        return New-SecurityCheck -CheckName 'Remote Desktop (RDP)' -Status 'Good' -Message 'Remote Desktop requires Network Level Authentication and RDP-TLS with high encryption.'
    } catch {
        return New-SecurityCheck -CheckName 'Remote Desktop (RDP)' -Status 'Error' -Message "Could not retrieve Remote Desktop status. Error: $($_.Exception.Message)"
    }
}

function Get-LAPSStatus {
    try {
        $policyKey = 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS'
        $stateKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS'

        if (Test-RegistryKey -Path $policyKey) {
            $encryptionRequired = Get-RegistryValue -Path $policyKey -Name 'EncryptionRequired'
            $passwordAge = Get-RegistryValue -Path $policyKey -Name 'PasswordAge'
            $state = Get-RegistryValue -Path $stateKey -Name 'State'

            if ($encryptionRequired -ne 1) {
                return New-SecurityCheck -CheckName 'LAPS' -Status 'Bad' -Message 'Windows LAPS is configured but does not require encryption of the stored password.'
            }

            return New-SecurityCheck -CheckName 'LAPS' -Status 'Good' -Message "Windows LAPS is configured with encryption required and a password age of $passwordAge days (state: $state)."
        }

        $admPwd = Get-Module -ListAvailable -Name 'AdmPwd'
        if ($admPwd) {
            return New-SecurityCheck -CheckName 'LAPS' -Status 'Warning' -Message 'Only the legacy LAPS PowerShell module (AdmPwd) is present. Migrate to Windows LAPS.'
        }

        return New-SecurityCheck -CheckName 'LAPS' -Status 'Bad' -Message 'Neither Windows LAPS nor the legacy AdmPwd module is configured on this machine.'
    } catch {
        return New-SecurityCheck -CheckName 'LAPS' -Status 'Error' -Message "Could not retrieve LAPS status. Error: $($_.Exception.Message)"
    }
}

function Get-WindowsHelloStatus {
    try {
        $passportEnabled = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\PassportForWork' -Name 'Enabled'
        $useHello = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\PassportForWork' -Name 'UseWindowsHelloForBusiness'

        if ($passportEnabled -eq 1 -or $useHello -eq 1) {
            return New-SecurityCheck -CheckName 'Windows Hello for Business' -Status 'Good' -Message 'Windows Hello for Business is enabled.'
        }

        if (Test-RegistryKey -Path 'HKLM:\SOFTWARE\Microsoft\PassportForWork') {
            return New-SecurityCheck -CheckName 'Windows Hello for Business' -Status 'Warning' -Message 'Windows Hello for Business is present but not enabled. Deploy it through an Intune or policy backed certificate.'
        }

        return New-SecurityCheck -CheckName 'Windows Hello for Business' -Status 'Bad' -Message 'Windows Hello for Business is not enabled.'
    } catch {
        return New-SecurityCheck -CheckName 'Windows Hello for Business' -Status 'Error' -Message "Could not retrieve Windows Hello status. Error: $($_.Exception.Message)"
    }
}

# --- Policy and hardening ---

function Get-ExecutionPolicyStatus {
    try {
        $policies = Get-ExecutionPolicy -List

        $remoteSigned = $policies | Where-Object { $_.Scope -eq 'MachinePolicy' -or $_.Scope -eq 'UserPolicy' }
        $unrestricted = $policies | Where-Object { $_.ExecutionPolicy -eq 'Unrestricted' -and ($_.Scope -eq 'Process' -or $_.Scope -eq 'CurrentUser') }

        if ($unrestricted) {
            return New-SecurityCheck -CheckName 'PowerShell Execution Policy' -Status 'Bad' -Message 'An effective execution policy of Unrestricted is set.'
        }

        if (-not $remoteSigned) {
            return New-SecurityCheck -CheckName 'PowerShell Execution Policy' -Status 'Warning' -Message 'No Group Policy execution policy is configured, so the default applies.'
        }

        $bypass = $remoteSigned | Where-Object { $_.ExecutionPolicy -eq 'Bypass' }
        if ($bypass) {
            return New-SecurityCheck -CheckName 'PowerShell Execution Policy' -Status 'Bad' -Message 'A Group Policy execution policy of Bypass is set.'
        }

        return New-SecurityCheck -CheckName 'PowerShell Execution Policy' -Status 'Good' -Message 'A Group Policy execution policy of RemoteSigned or stricter is configured.'
    } catch {
        return New-SecurityCheck -CheckName 'PowerShell Execution Policy' -Status 'Error' -Message "Could not retrieve PowerShell Execution Policy status. Error: $($_.Exception.Message)"
    }
}

function Get-SMBv1Status {
    try {
        $smb1 = (Get-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol' -ErrorAction Stop).State

        if ($smb1 -eq 'Enabled') {
            return New-SecurityCheck -CheckName 'SMBv1' -Status 'Bad' -Message 'SMBv1 is enabled. Disable it.'
        }

        return New-SecurityCheck -CheckName 'SMBv1' -Status 'Good' -Message 'SMBv1 is disabled.'
    } catch {
        return New-SecurityCheck -CheckName 'SMBv1' -Status 'Error' -Message "Could not retrieve SMBv1 status. Error: $($_.Exception.Message)"
    }
}

function Get-SMBSigningStatus {
    try {
        $server = $null
        $client = $null

        try {
            $server = Get-SmbServerConfiguration -ErrorAction Stop
        } catch {
            try {
                $sp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction Stop
                $server = [pscustomobject]@{ EnableSecuritySignature = [bool]$sp.RequireSecuritySignature; EnableSMBEncryption = [bool]$sp.EncryptData }
            } catch { $server = $null }
        }

        try {
            $client = Get-SmbClientConfiguration -ErrorAction Stop
        } catch {
            try {
                $cp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' -ErrorAction Stop
                $client = [pscustomobject]@{ EnableSecuritySignature = [bool]$cp.RequireSecuritySignature }
            } catch { $client = $null }
        }

        if ($null -eq $server -and $null -eq $client) {
            return New-SecurityCheck -CheckName 'SMB Signing and Encryption' -Status 'Error' -Message 'Could not read SMB signing settings from the SMB cmdlets or the registry.'
        }

        $findings = @()

        if ($null -eq $server) {
            $findings += 'server signing settings could not be read'
        } elseif (-not $server.EnableSecuritySignature) {
            $findings += 'the server does not require SMB signing'
        }

        if ($null -eq $server) {
            # already reported above
        } elseif (-not $server.EnableSMBEncryption) {
            $findings += 'SMB encryption is not enabled on the server'
        }

        if ($null -eq $client) {
            $findings += 'client signing settings could not be read'
        } elseif (-not $client.EnableSecuritySignature) {
            $findings += 'the client does not sign outgoing SMB traffic'
        }

        if ($findings.Count -eq 0) {
            return New-SecurityCheck -CheckName 'SMB Signing and Encryption' -Status 'Good' -Message 'SMB signing is required on both ends and SMB encryption is enabled.'
        }

        return New-SecurityCheck -CheckName 'SMB Signing and Encryption' -Status 'Warning' -Message ('Findings: ' + ($findings -join '; ') + '.')
    } catch {
        return New-SecurityCheck -CheckName 'SMB Signing and Encryption' -Status 'Error' -Message "Could not retrieve SMB signing status. Error: $($_.Exception.Message)"
    }
}

function Get-LocalAdminsStatus {
    try {
        $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Where-Object { $_.ObjectClass -eq 'User' })
        $extra = @($members | Where-Object { $_.Name.Split('\')[-1] -ne 'Administrator' })
        if ($extra.Count -eq 0) {
            return New-SecurityCheck -CheckName 'Local Administrators' -Status 'Good' -Message 'Only the built-in Administrator account is a member of the local Administrators group.'
        }
        $names = @($extra | Select-Object -First 4 | ForEach-Object { $_.Name })
        return New-SecurityCheck -CheckName 'Local Administrators' -Status 'Warning' -Message ("$($extra.Count) extra local administrator account(s): " + ($names -join ', ') + '. Review whether every one of them needs admin rights.')
    } catch {
        return New-SecurityCheck -CheckName 'Local Administrators' -Status 'Error' -Message "Could not read the local Administrators group. Error: $($_.Exception.Message)"
    }
}

function Get-DefenderExclusionsStatus {
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $paths = @($pref.ExclusionPath | Where-Object { $_ })
        $procs = @($pref.ExclusionProcess | Where-Object { $_ })
        $exts  = @($pref.ExclusionExtension | Where-Object { $_ })
        $total = $paths.Count + $procs.Count + $exts.Count
        if ($total -eq 0) {
            return New-SecurityCheck -CheckName 'Defender Exclusions' -Status 'Good' -Message 'No Defender path, process or extension exclusions are configured.'
        }
        $samples = @($paths + $procs + $exts | Select-Object -First 5)
        $broad = @($paths | Where-Object { $_ -match '^[A-Za-z]:\\?$' -or $_ -match 'Downloads|Temp' }).Count
        $status = if ($broad -gt 0) { 'Bad' } else { 'Warning' }
        return New-SecurityCheck -CheckName 'Defender Exclusions' -Status $status -Message ("$($paths.Count) path, $($procs.Count) process and $($exts.Count) extension exclusion(s): " + ($samples -join ', ') + '.' + $(if ($broad -gt 0) { ' A broad drive, Downloads or Temp exclusion significantly weakens Defender.' } else { '' }))
    } catch {
        return New-SecurityCheck -CheckName 'Defender Exclusions' -Status 'Error' -Message "Could not read Defender exclusions. Error: $($_.Exception.Message)"
    }
}

function Get-BitLockerRecoveryStatus {
    try {
        $vol = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        if (-not $vol -or $vol.VolumeStatus -ne 'FullyEncrypted') {
            return New-SecurityCheck -CheckName 'BitLocker Recovery Key' -Status 'Warning' -Message "System drive is not fully encrypted, so no recovery key protector exists yet (status: $($vol.VolumeStatus))."
        }
        $types = @($vol.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType })
        $hasRecovery = @($types | Where-Object { $_ -match 'RecoveryPassword|NumericalPassword|ExternalKey' }).Count -gt 0
        if ($hasRecovery) {
            return New-SecurityCheck -CheckName 'BitLocker Recovery Key' -Status 'Good' -Message ("BitLocker recovery key protector present (" + (($types | Select-Object -Unique) -join ', ') + '). Confirm the key is escrowed in Entra ID or AD.')
        }
        return New-SecurityCheck -CheckName 'BitLocker Recovery Key' -Status 'Warning' -Message ("BitLocker protectors found (" + (($types | Select-Object -Unique) -join ', ') + ") but no recovery password protector. Add and back up one: manage-bde -protectors -add C: -RecoveryPassword.")
    } catch {
        return New-SecurityCheck -CheckName 'BitLocker Recovery Key' -Status 'Error' -Message "Could not read BitLocker key protectors. Error: $($_.Exception.Message)"
    }
}

function Get-AppControlStatus {
    try {
        $wdac = 0
        try {
            $dg = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
            if ($null -ne $dg.CodeIntegrityPolicyEnforcementStatus) { $wdac = [int]$dg.CodeIntegrityPolicyEnforcementStatus }
        } catch { $wdac = 0 }
        $applockerRules = 0
        try {
            $pol = Get-AppLockerPolicy -Effective -ErrorAction Stop
            if ($pol) { $applockerRules = @($pol.RuleCollections | Where-Object { $_ }).Count }
        } catch { $applockerRules = 0 }
        if ($wdac -eq 1 -or $applockerRules -gt 0) {
            return New-SecurityCheck -CheckName 'AppLocker or WDAC' -Status 'Good' -Message ("Application control is active (WDAC enforcement status: $wdac; AppLocker rule collections: $applockerRules).")
        }
        if ($wdac -eq 2) {
            return New-SecurityCheck -CheckName 'AppLocker or WDAC' -Status 'Warning' -Message 'WDAC is in audit-only mode (status 2). Review the audit events and switch to enforced mode when ready.'
        }
        return New-SecurityCheck -CheckName 'AppLocker or WDAC' -Status 'Warning' -Message 'No AppLocker or WDAC code integrity policy is enforced. Consider WDAC or AppLocker to restrict which applications can run.'
    } catch {
        return New-SecurityCheck -CheckName 'AppLocker or WDAC' -Status 'Error' -Message "Could not read application control status. Error: $($_.Exception.Message)"
    }
}

function Get-TLSStatus {
    try {
        $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
        $legacy = @('SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1')
        $enabled = @()
        foreach ($name in $legacy) {
            foreach ($side in @('Client','Server')) {
                $p = Join-Path (Join-Path $base $name) $side
                if (Test-Path $p) {
                    $v = (Get-ItemProperty -Path $p -Name 'Enabled' -ErrorAction SilentlyContinue).Enabled
                    $d = (Get-ItemProperty -Path $p -Name 'DisabledByDefault' -ErrorAction SilentlyContinue).DisabledByDefault
                    if ($null -ne $v -and [int]$v -eq 1 -and ($null -eq $d -or [int]$d -eq 0)) { $enabled += ($name + ' ' + $side) }
                }
            }
        }
        $tls12Server = Join-Path (Join-Path $base 'TLS 1.2') 'Server'
        $tls12Off = (Test-Path $tls12Server) -and ((Get-ItemProperty -Path $tls12Server -Name 'Enabled' -ErrorAction SilentlyContinue).Enabled -eq 0)
        if ($enabled.Count -gt 0) {
            $status = if (@($enabled | Where-Object { $_ -match 'SSL' }).Count -gt 0) { 'Bad' } else { 'Warning' }
            return New-SecurityCheck -CheckName 'TLS Protocols' -Status $status -Message ('Legacy protocols are enabled: ' + ($enabled -join ', ') + '. Disable SSL 2.0/3.0 and TLS 1.0/1.1 in SCHANNEL settings.')
        }
        if ($tls12Off) { return New-SecurityCheck -CheckName 'TLS Protocols' -Status 'Bad' -Message 'TLS 1.2 appears disabled for the server side. Enable TLS 1.2 (and 1.3) in SCHANNEL settings.' }
        return New-SecurityCheck -CheckName 'TLS Protocols' -Status 'Good' -Message 'No legacy SSL/TLS protocols are explicitly enabled; TLS 1.2+ remains available.'
    } catch {
        return New-SecurityCheck -CheckName 'TLS Protocols' -Status 'Error' -Message "Could not read SCHANNEL protocol settings. Error: $($_.Exception.Message)"
    }
}

function Get-FirewallRulesStatus {
    try {
        $allow = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop)
        $broad = @($allow | Where-Object { @($_.Profile) -contains 'Any' -and @($_.RemoteAddress) -contains 'Any' })
        if ($broad.Count -gt 25) {
            return New-SecurityCheck -CheckName 'Firewall Rules' -Status 'Warning' -Message ("$($allow.Count) enabled inbound allow rules, $($broad.Count) open to Any remote address on Any profile. Review and disable rules you do not need.")
        }
        return New-SecurityCheck -CheckName 'Firewall Rules' -Status 'Good' -Message ("$($allow.Count) enabled inbound allow rule(s); $($broad.Count) are open to Any remote address on Any profile - within a normal range.")
    } catch {
        return New-SecurityCheck -CheckName 'Firewall Rules' -Status 'Error' -Message "Could not read firewall rules. Error: $($_.Exception.Message)"
    }
}

# --- Main script ---

$scriptVersion = '3.1'

function Get-RemediationHint {
    param([string]$Name)
    $rules = @(
        @('*Memory Integrity*', 'Turn on Memory integrity under Windows Security > Device security > Core isolation.'),
        @('*Credential Guard*', 'Enable Credential Guard via Group Policy: Computer Configuration > Administrative Templates > System > Device Guard > Turn on Virtualization Based Security.'),
        @('*Secure Boot*', 'Enable Secure Boot in UEFI/BIOS settings (turn off CSM/Legacy boot first).'),
        @('*TPM*', 'Enable TPM 2.0 in UEFI firmware; clear and re-own it in tpm.msc if it is not ready.'),
        @('*BitLocker*', 'Enable BitLocker for the system drive (Settings > Privacy and security > Device encryption) or run manage-bde -on C:.'),
        @('*User Account Control*', 'Set UAC to the second-highest level and keep the secure desktop prompt enabled (User Accounts > Change User Account Control settings).'),
        @('*Defender (enhanced)*', 'Turn on tamper protection, PUA blocking, network protection and cloud protection in Windows Security > Virus and threat protection.'),
        @('*Defender*', 'Enable Microsoft Defender Antivirus real-time protection and keep signatures current.'),
        @('*Attack Surface Reduction*', 'Enable the recommended ASR rules in Microsoft Defender (Block mode).'),
        @('*Controlled Folder Access*', 'Enable Controlled folder access under Windows Security > Virus and threat protection > Ransomware protection.'),
        @('*Firewall*', 'Turn on Windows Defender Firewall for the Domain, Private and Public profiles and limit inbound allow rules.'),
        @('*Windows Update*', 'Set Windows Update to automatic and install pending updates (Settings > Windows Update).'),
        @('*Guest Account*', 'Disable the built-in Guest account: net user Guest /active:no'),
        @('*Network Sharing*', 'Remove non-administrative SMB shares: review Get-SmbShare, then Remove-SmbShare for anything not needed.'),
        @('*Remote Desktop*', 'Disable RDP if you do not need it, or require Network Level Authentication and the TLS security layer.'),
        @('*LAPS*', 'Deploy Windows LAPS (Entra or on-prem AD) with password encryption and remove the legacy AdmPwd client.'),
        @('*Windows Hello*', 'Enable Windows Hello for Business under Settings > Accounts > Sign-in options.'),
        @('*Execution Policy*', 'Set a sensible execution policy: Set-ExecutionPolicy RemoteSigned (CurrentUser or LocalMachine).'),
        @('*SMBv1*', 'Disable SMBv1: Disable-WindowsOptionalFeature -Online -FeatureName smb1protocol'),
        @('*SMB Signing*', 'Require SMB signing and encryption on client and server (Set-SmbClientConfiguration / Set-SmbServerConfiguration with -RequireSecuritySignature and -EncryptData).'),
        @('*Audit Policy*', 'Enable Logon/Logoff audit policy: auditpol /set /subcategory:Logon /success:enable /failure:enable'),
        @('*Local Administrators*', 'Remove unnecessary local admin rights: Get-LocalGroupMember -SID S-1-5-32-544, then Remove-LocalGroupMember for accounts that do not need it (prefer just-in-time admin).'),
        @('*Defender Exclusions*', 'Review Defender exclusions in Windows Security > Virus and threat protection > Manage settings > Exclusions; remove broad drive, Downloads or Temp paths.'),
        @('*BitLocker Recovery*', 'Add a recovery password protector and back it up to Entra ID / AD: manage-bde -protectors -add C: -RecoveryPassword'),
        @('*AppLocker or WDAC*', 'Deploy a WDAC or AppLocker policy (start in audit mode, review events, then enforce) to restrict which applications can run.'),
        @('*TLS Protocols*', 'Disable SSL 2.0/3.0 and TLS 1.0/1.1 via SCHANNEL registry keys or Group Policy (Computer Configuration > Administrative Templates > Network > SSL Configuration Settings) and keep TLS 1.2/1.3 enabled.'),
        @('*Firewall Rules*', 'Review enabled inbound allow rules: Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True; disable rules open to Any remote address on Any profile that are not required.')
    )
    foreach ($rule in $rules) {
        if ($Name -like $rule[0]) { return $rule[1] }
    }
    return ''
}

function Get-ComplianceMapping {
    param([string]$Name)
    $map = @(
        @('*Memory Integrity*',        'CIS 18.9.5.1',  'NIS2 Art.21(2)(a)', 'ISO27001 A.8.8'),
        @('*Credential Guard*',        'CIS 18.9.5.2',  'NIS2 Art.21(2)(i)', 'ISO27001 A.8.5'),
        @('*Secure Boot*',             'CIS 18.9.5.1',  'NIS2 Art.21(2)(a)', 'ISO27001 A.8.9'),
        @('*TPM*',                     'CIS 18.9.10.1', 'NIS2 Art.21(2)(h)', 'ISO27001 A.8.24'),
        @('*BitLocker Recovery*',      'CIS 18.10.9.2', 'NIS2 Art.21(2)(c)', 'ISO27001 A.8.24'),
        @('*BitLocker*',               'CIS 18.10.9.1', 'NIS2 Art.21(2)(h)', 'ISO27001 A.8.24'),
        @('*User Account Control*',    'CIS 2.3.17.1',  'NIS2 Art.21(2)(i)', 'ISO27001 A.8.2'),
        @('*Defender Exclusions*',     'CIS 18.10.43.4','NIS2 Art.21(2)(a)', 'ISO27001 A.8.7'),
        @('*Defender (enhanced)*',     'CIS 18.10.43.6','NIS2 Art.21(2)(a)', 'ISO27001 A.8.7'),
        @('*Defender*',                'CIS 18.10.43.1','NIS2 Art.21(2)(a)', 'ISO27001 A.8.7'),
        @('*Attack Surface Reduction*','CIS 18.10.43.5','NIS2 Art.21(2)(a)', 'ISO27001 A.8.7'),
        @('*Controlled Folder Access*','CIS 18.10.43.5','NIS2 Art.21(2)(c)', 'ISO27001 A.8.7'),
        @('*Firewall Rules*',          'CIS 9.1.1',     'NIS2 Art.21(2)(e)', 'ISO27001 A.8.20'),
        @('*Firewall*',                'CIS 9.1.1',     'NIS2 Art.21(2)(e)', 'ISO27001 A.8.20'),
        @('*Windows Update*',          'CIS 18.10.92.2','NIS2 Art.21(2)(e)', 'ISO27001 A.8.8'),
        @('*Guest Account*',           'CIS 2.3.1.2',   'NIS2 Art.21(2)(i)', 'ISO27001 A.5.15'),
        @('*Network Sharing*',         'CIS 2.3.10.1',  'NIS2 Art.21(2)(i)', 'ISO27001 A.8.20'),
        @('*Remote Desktop*',          'CIS 18.10.57.3','NIS2 Art.21(2)(i)', 'ISO27001 A.8.20'),
        @('*LAPS*',                    'CIS 18.10.41.1','NIS2 Art.21(2)(i)', 'ISO27001 A.8.2'),
        @('*Windows Hello*',           'CIS 18.10.9.3', 'NIS2 Art.21(2)(j)', 'ISO27001 A.8.5'),
        @('*Execution Policy*',        'CIS 18.10.90.1','NIS2 Art.21(2)(a)', 'ISO27001 A.8.19'),
        @('*SMBv1*',                   'CIS 18.4.4',    'NIS2 Art.21(2)(e)', 'ISO27001 A.8.20'),
        @('*SMB Signing*',             'CIS 2.3.8.1',   'NIS2 Art.21(2)(h)', 'ISO27001 A.8.24'),
        @('*Audit Policy*',            'CIS 17.5.1',    'NIS2 Art.21(2)(b)', 'ISO27001 A.8.15'),
        @('*Local Administrators*',    'CIS 2.3.1.1',   'NIS2 Art.21(2)(i)', 'ISO27001 A.8.2'),
        @('*AppLocker or WDAC*',       'CIS 18.9.5.3',  'NIS2 Art.21(2)(a)', 'ISO27001 A.8.19'),
        @('*TLS Protocols*',           'CIS 18.4.1',    'NIS2 Art.21(2)(h)', 'ISO27001 A.8.24')
    )
    foreach ($entry in $map) {
        if ($Name -like $entry[0]) {
            return [ordered]@{
                cis      = $entry[1]
                nis2     = $entry[2]
                iso27001 = $entry[3]
            }
        }
    }
    return [ordered]@{ cis = 'CIS General'; nis2 = 'NIS2 Art.21(2)(a)'; iso27001 = 'ISO27001 A.8.9' }
}

function Get-GradeBand {
    param([int]$Score)
    if ($Score -ge 90) { return @{ Grade = 'A'; Label = 'Excellent'; Color = 'Green' } }
    if ($Score -ge 80) { return @{ Grade = 'B'; Label = 'Good'; Color = 'Green' } }
    if ($Score -ge 70) { return @{ Grade = 'C'; Label = 'Fair'; Color = 'Yellow' } }
    if ($Score -ge 60) { return @{ Grade = 'D'; Label = 'Weak'; Color = 'Yellow' } }
    return @{ Grade = 'F'; Label = 'Critical'; Color = 'Red' }
}

function ConvertTo-SarifReport {
    param(
        [Parameter(Mandatory = $true)]
        [object]$ReportObject
    )
    $rules = @()
    $sarifResults = @()
    $idx = 0
    foreach ($chk in @($ReportObject.checks)) {
        $idx++
        $ruleId = 'WSC-{0:D2}' -f $idx
        $tags = @()
        if ($chk.controls) {
            if ($chk.controls.cis)      { $tags += [string]$chk.controls.cis }
            if ($chk.controls.nis2)     { $tags += [string]$chk.controls.nis2 }
            if ($chk.controls.iso27001) { $tags += [string]$chk.controls.iso27001 }
        }
        $rules += [ordered]@{
            id               = $ruleId
            name             = [string]$chk.name
            shortDescription = [ordered]@{ text = [string]$chk.name }
            help             = [ordered]@{ text = if ($chk.remediation) { [string]$chk.remediation } else { [string]$chk.message } }
            properties       = [ordered]@{ category = [string]$chk.category; tags = $tags }
        }
        if ($chk.status -ne 'Good') {
            $lvl = if ($chk.status -eq 'Warning') { 'warning' } else { 'error' }
            $sarifResults += [ordered]@{
                ruleId    = $ruleId
                level     = $lvl
                message   = [ordered]@{ text = ("[" + $chk.status + "] " + $chk.name + ": " + $chk.message) }
                locations = @(
                    [ordered]@{
                        physicalLocation = [ordered]@{
                            artifactLocation = [ordered]@{ uri = ("host://" + $ReportObject.computer) }
                        }
                    }
                )
            }
        }
    }
    return [ordered]@{
        '$schema' = 'https://json.schemastore.org/sarif-2.1.0.json'
        version   = '2.1.0'
        runs      = @(
            [ordered]@{
                tool    = [ordered]@{
                    driver = [ordered]@{
                        name           = 'Windows-Security-Checks'
                        version        = [string]$ReportObject.version
                        informationUri = 'https://github.com/joe-shenouda/Windows-Security-Checks'
                        rules          = $rules
                    }
                }
                results = $sarifResults
            }
        )
    }
}

# --- Fleet rollup mode (-MergeReports) ---

if ($MergeReports) {
    if (-not (Test-Path -LiteralPath $MergeReports -PathType Container)) {
        Write-Host ("MergeReports directory not found: '" + $MergeReports + "'") -ForegroundColor Red
        exit 1
    }
    if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null }
    $resolvedOut = (Resolve-Path -LiteralPath $OutputDir).Path
    $jsonFiles = @(Get-ChildItem -LiteralPath $MergeReports -Filter '*.json' -File -ErrorAction SilentlyContinue)
    $hostRows = @()
    $failingCounts = @{}
    foreach ($jf in $jsonFiles) {
        try {
            $doc = Get-Content -LiteralPath $jf.FullName -Raw | ConvertFrom-Json -ErrorAction Stop
            if ($null -eq $doc.checks) { continue }
            $goodC = @($doc.checks | Where-Object { $_.status -eq 'Good' }).Count
            $warnC = @($doc.checks | Where-Object { $_.status -eq 'Warning' }).Count
            $badC  = @($doc.checks | Where-Object { $_.status -eq 'Bad' }).Count
            $errC  = @($doc.checks | Where-Object { $_.status -eq 'Error' }).Count
            $topBad = @($doc.checks | Where-Object { $_.status -ne 'Good' } | Select-Object -First 3 | ForEach-Object { $_.name }) -join '; '
            foreach ($c in @($doc.checks | Where-Object { $_.status -ne 'Good' })) {
                $cn = [string]$c.name
                if (-not $failingCounts.ContainsKey($cn)) {
                    $ctrl = if ($c.controls) { $c.controls } else { Get-ComplianceMapping -Name $cn }
                    $failingCounts[$cn] = @{ Count = 0; CIS = $ctrl.cis; NIS2 = $ctrl.nis2; ISO = $ctrl.iso27001 }
                }
                $failingCounts[$cn].Count++
            }
            $hostRows += [PSCustomObject]@{
                Computer    = [string]$doc.computer
                Score       = [int]$doc.score
                Grade       = [string]$doc.grade
                Good        = $goodC
                Warning     = $warnC
                Bad         = $badC
                Error       = $errC
                GeneratedAt = [string]$doc.generatedAt
                TopIssues   = $topBad
            }
        } catch {
            Write-Host ("Skipping invalid JSON file '" + $jf.Name + "': " + $_.Exception.Message) -ForegroundColor Yellow
        }
    }
    if ($hostRows.Count -eq 0) {
        Write-Host ("No valid Windows-Security-Checks JSON reports found in '" + $MergeReports + "'.") -ForegroundColor Yellow
        exit 1
    }
    $fleetStamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $fleetCsvPath = Join-Path $resolvedOut ("FleetScorecard_" + $fleetStamp + ".csv")
    $fleetHtmlPath = Join-Path $resolvedOut ("FleetScorecard_" + $fleetStamp + ".html")
    $hostRows | Sort-Object Score | Export-Csv -Path $fleetCsvPath -NoTypeInformation -Encoding UTF8
    $avgScore = [int][math]::Round(($hostRows | Measure-Object -Property Score -Average).Average)
    $rowsHtml = ($hostRows | Sort-Object Score | ForEach-Object {
        "<tr><td>" + [System.Net.WebUtility]::HtmlEncode($_.Computer) + "</td><td><b>" + $_.Score + "/100</b> (" + [System.Net.WebUtility]::HtmlEncode($_.Grade) + ")</td><td>" + $_.Good + "</td><td>" + $_.Warning + "</td><td>" + $_.Bad + "</td><td>" + [System.Net.WebUtility]::HtmlEncode($_.TopIssues) + "</td></tr>"
    }) -join "`n"
    $topFailHtml = ($failingCounts.GetEnumerator() | Sort-Object { $_.Value.Count } -Descending | Select-Object -First 10 | ForEach-Object {
        "<tr><td>" + [System.Net.WebUtility]::HtmlEncode($_.Key) + "</td><td>" + $_.Value.Count + "/" + $hostRows.Count + "</td><td>" + [System.Net.WebUtility]::HtmlEncode($_.Value.CIS + ' / ' + $_.Value.NIS2 + ' / ' + $_.Value.ISO) + "</td></tr>"
    }) -join "`n"
    $fleetHtml = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Windows Security Fleet Scorecard</title>
<style>
body{margin:0;background:#0b1120;color:#e5e7eb;font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:28px 20px 60px}
.card{background:#111a2e;border:1px solid #1e2a44;border-radius:12px;padding:18px;margin-bottom:18px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:10px;border-bottom:1px solid #1e2a44}
th{color:#94a3b8;font-size:13px;text-transform:uppercase}
</style>
</head>
<body><div class="wrap">
<h1>Windows Security Fleet Scorecard</h1>
<div class="card"><b>Hosts:</b> $($hostRows.Count) &middot; <b>Average Score:</b> $avgScore/100 &middot; <b>Generated:</b> $(Get-Date -Format 'yyyy-MM-dd HH:mm')</div>
<div class="card"><h2>Host Posture</h2><table><thead><tr><th>Computer</th><th>Score</th><th>Good</th><th>Warning</th><th>Bad</th><th>Top Issues</th></tr></thead><tbody>$rowsHtml</tbody></table></div>
<div class="card"><h2>Most Common Failing Controls</h2><table><thead><tr><th>Check</th><th>Affected Hosts</th><th>Compliance Mappings</th></tr></thead><tbody>$topFailHtml</tbody></table></div>
</div></body></html>
"@
    Set-Content -Path $fleetHtmlPath -Value $fleetHtml -Encoding UTF8
    Write-Host ("Fleet CSV saved to '" + $fleetCsvPath + "'") -ForegroundColor Green
    Write-Host ("Fleet HTML saved to '" + $fleetHtmlPath + "'") -ForegroundColor Green
    if ($OpenReport) { Start-Process $fleetHtmlPath }
    if (-not $NoPause) { Read-Host "Press Enter to exit..." }
    exit 0
}

# --- Collection ---

$hostName = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'Unknown host' }

if (-not $Demo) {
    Write-Host ""
    Write-Host "  +==========================================================+" -ForegroundColor DarkCyan
    Write-Host "  |    W I N D O W S   S E C U R I T Y   C H E C K S         |" -ForegroundColor Cyan
    Write-Host "  |    Windows 11 hardening audit  -  v$scriptVersion                 |" -ForegroundColor DarkGray
    Write-Host "  |    by Joe Shenouda  -  https://www.shenouda.nl             |" -ForegroundColor DarkGray
    Write-Host "  +==========================================================+" -ForegroundColor DarkCyan
    Write-Host ("   Host: " + $hostName + "   " + (Get-Date -Format 'yyyy-MM-dd HH:mm')) -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "Running Windows Security Checks..." -ForegroundColor Cyan

    $coreChecks = @(
        Get-SecureBootStatus
        Get-MemoryIntegrityStatus
        Get-CredentialGuardStatus
        Get-TpmStatus
        Get-BitLockerStatus
        Get-BitLockerRecoveryStatus
        Get-UACStatus
    )
    $protectionChecks = @(
        Get-DefenderStatus
        Get-DefenderEnhancedStatus
        Get-ASRStatus
        Get-ControlledFolderAccessStatus
        Get-FirewallStatus
        Get-FirewallRulesStatus
        Get-DefenderExclusionsStatus
        Get-WindowsUpdateStatus
    )
    $accessChecks = @(
        Get-GuestAccountStatus
        Get-NetworkSharingStatus
        Get-RDPStatus
        Get-LAPSStatus
        Get-WindowsHelloStatus
        Get-LocalAdminsStatus
    )
    $hardeningChecks = @(
        Get-ExecutionPolicyStatus
        Get-SMBv1Status
        Get-SMBSigningStatus
        Get-AuditPolicyStatus
        Get-AppControlStatus
        Get-TLSStatus
    )
    $groups = @(
        @{ Title = 'Core platform security'; Checks = $coreChecks },
        @{ Title = 'Protection'; Checks = $protectionChecks },
        @{ Title = 'Access control'; Checks = $accessChecks },
        @{ Title = 'Policy and hardening'; Checks = $hardeningChecks }
    )
}
else {
    Write-Host ""
    Write-Host "  DEMO MODE - no system checks are performed; a sample report is generated." -ForegroundColor Yellow
    $groups = @(
        @{ Title = 'Core platform security'; Checks = @(
            New-SecurityCheck -CheckName 'Secure Boot' -Status 'Good' -Message 'Secure Boot is enabled and the firmware is trusted.'
            New-SecurityCheck -CheckName 'Memory Integrity (VBS)' -Status 'Bad' -Message 'Memory integrity (HVCI) is turned off.'
            New-SecurityCheck -CheckName 'Credential Guard' -Status 'Warning' -Message 'Credential Guard is not running; LSA protection is the only mitigation.'
            New-SecurityCheck -CheckName 'TPM' -Status 'Good' -Message 'TPM 2.0 is present, ready and enabled.'
            New-SecurityCheck -CheckName 'BitLocker' -Status 'Good' -Message 'BitLocker is on for the system drive (XTS-AES 256, fully encrypted).'
            New-SecurityCheck -CheckName 'BitLocker Recovery Key' -Status 'Good' -Message 'Recovery password protector present (Tpm, RecoveryPassword). Confirm the key is escrowed in Entra ID.'
            New-SecurityCheck -CheckName 'User Account Control (UAC)' -Status 'Good' -Message 'UAC is enabled with the secure desktop prompt.'
        ) },
        @{ Title = 'Protection'; Checks = @(
            New-SecurityCheck -CheckName 'Windows Defender' -Status 'Good' -Message 'Microsoft Defender Antivirus is enabled and running.'
            New-SecurityCheck -CheckName 'Windows Defender (enhanced)' -Status 'Warning' -Message 'Tamper protection is on, but network protection is off.'
            New-SecurityCheck -CheckName 'Attack Surface Reduction (ASR)' -Status 'Warning' -Message '3 critical ASR rules are not in Block mode.'
            New-SecurityCheck -CheckName 'Controlled Folder Access' -Status 'Good' -Message 'Controlled folder access is enabled.'
            New-SecurityCheck -CheckName 'Firewall' -Status 'Good' -Message 'Windows Firewall is enabled for all profiles.'
            New-SecurityCheck -CheckName 'Firewall Rules' -Status 'Good' -Message '24 enabled inbound allow rules; 6 are open to Any remote address on Any profile - within a normal range.'
            New-SecurityCheck -CheckName 'Defender Exclusions' -Status 'Warning' -Message '1 path, 0 process and 0 extension exclusion(s): C:\Users\SKIKK\Downloads.'
            New-SecurityCheck -CheckName 'Windows Update' -Status 'Bad' -Message '4 updates are pending and automatic updates are disabled.'
        ) },
        @{ Title = 'Access control'; Checks = @(
            New-SecurityCheck -CheckName 'Guest Account' -Status 'Good' -Message 'The built-in Guest account is disabled.'
            New-SecurityCheck -CheckName 'Network Sharing' -Status 'Warning' -Message '1 non-administrative SMB share was found.'
            New-SecurityCheck -CheckName 'Remote Desktop (RDP)' -Status 'Good' -Message 'RDP is disabled or requires NLA with the TLS layer.'
            New-SecurityCheck -CheckName 'LAPS' -Status 'Bad' -Message 'Windows LAPS is not configured.'
            New-SecurityCheck -CheckName 'Windows Hello for Business' -Status 'Good' -Message 'Windows Hello for Business is enrolled.'
            New-SecurityCheck -CheckName 'Local Administrators' -Status 'Warning' -Message '1 extra local administrator account: ACME\helpdesk-admin. Review whether every one of them needs admin rights.'
        ) },
        @{ Title = 'Policy and hardening'; Checks = @(
            New-SecurityCheck -CheckName 'PowerShell Execution Policy' -Status 'Warning' -Message 'The effective execution policy for the machine is Unrestricted.'
            New-SecurityCheck -CheckName 'SMBv1' -Status 'Good' -Message 'SMBv1 is disabled.'
            New-SecurityCheck -CheckName 'SMB Signing and Encryption' -Status 'Warning' -Message 'SMB signing is required for the server but not the client.'
            New-SecurityCheck -CheckName 'Audit Policy (Logon/Logoff)' -Status 'Good' -Message 'Logon/Logoff audit policy records Success and Failure events.'
            New-SecurityCheck -CheckName 'AppLocker or WDAC' -Status 'Warning' -Message 'No AppLocker or WDAC code integrity policy is enforced. Consider WDAC or AppLocker to restrict which applications can run.'
            New-SecurityCheck -CheckName 'TLS Protocols' -Status 'Good' -Message 'No legacy SSL/TLS protocols are explicitly enabled; TLS 1.2+ remains available.'
        ) }
    )
}

# --- Console output ---

Write-Host ([Environment]::NewLine + '--- Security Check Results ---' + [Environment]::NewLine) -ForegroundColor Cyan

foreach ($group in $groups) {
    Write-Host ("[" + $group.Title + "]") -ForegroundColor Cyan
    foreach ($result in $group.Checks) {
        $statusColor = switch ($result.Status) {
            'Good'    { 'Green' }
            'Bad'     { 'Red' }
            'Warning' { 'Yellow' }
            'Error'   { 'Magenta' }
        }
        Write-Host ("[" + $result.Status.ToUpper() + "]") -ForegroundColor $statusColor -NoNewline
        Write-Host (" " + $result.CheckName + ": " + $result.Message)
    }
    Write-Host ""
}

# --- Score, categories and findings ---

$weights = @{ Good = 1.0; Warning = 0.5; Bad = 0.0 }
$counts = [ordered]@{ Good = 0; Warning = 0; Bad = 0; Error = 0 }
$earned = 0.0
$possible = 0.0
$results = @()
foreach ($group in $groups) {
    foreach ($r in $group.Checks) {
        $results += $r
        if ($counts.Contains($r.Status)) { $counts[$r.Status] = $counts[$r.Status] + 1 }
        if ($weights.ContainsKey($r.Status)) {
            $possible += 1.0
            $earned += $weights[$r.Status]
        }
    }
}
$score = if ($possible -gt 0) { [int][math]::Round(100.0 * $earned / $possible) } else { 0 }
$band = Get-GradeBand -Score $score

$categorySummaries = @()
$findingObjects = @()
foreach ($group in $groups) {
    $gEarned = 0.0
    $gPossible = 0.0
    $gIssues = 0
    foreach ($r in $group.Checks) {
        if ($weights.ContainsKey($r.Status)) {
            $gPossible += 1.0
            $gEarned += $weights[$r.Status]
        }
        if ($r.Status -ne 'Good') {
            $gIssues++
            $findingObjects += [PSCustomObject]@{
                Category    = $group.Title
                Name        = $r.CheckName
                Status      = $r.Status
                Message     = $r.Message
                Remediation = (Get-RemediationHint -Name $r.CheckName)
            }
        }
    }
    $gScore = if ($gPossible -gt 0) { [int][math]::Round(100.0 * $gEarned / $gPossible) } else { 0 }
    $categorySummaries += [ordered]@{ title = $group.Title; score = $gScore; total = $group.Checks.Count; issues = $gIssues }
}

$filled = [int][math]::Round($score / 5.0)
$barText = ('#' * $filled) + ('-' * (20 - $filled))

Write-Host "--- Security Score ---" -ForegroundColor Cyan
Write-Host ("  [" + $barText + "]  " + $score + "/100   Grade " + $band.Grade + " (" + $band.Label + ")") -ForegroundColor $band.Color
foreach ($cs in $categorySummaries) {
    $catColor = if ($cs.Score -ge 80) { 'Green' } elseif ($cs.Score -ge 60) { 'Yellow' } else { 'Red' }
    Write-Host ("  " + $cs.Title.PadRight(24) + " " + ([string]$cs.Score).PadLeft(3) + "/100   issues: " + $cs.Issues) -ForegroundColor $catColor
}
Write-Host ("  Result: " + $counts['Good'] + " good, " + $counts['Warning'] + " warning, " + $counts['Bad'] + " bad, " + $counts['Error'] + " error") -ForegroundColor Gray
if ($findingObjects.Count -gt 0) {
    Write-Host ""
    Write-Host "--- Fix first ---" -ForegroundColor Cyan
    $priority = $findingObjects | Sort-Object @{ Expression = { if ($_.Status -eq 'Bad') { 0 } elseif ($_.Status -eq 'Error') { 1 } else { 2 } } }
    $top = @($priority | Select-Object -First 5)
    foreach ($f in $top) {
        $fc = if ($f.Status -eq 'Bad') { 'Red' } elseif ($f.Status -eq 'Error') { 'Magenta' } else { 'Yellow' }
        Write-Host ("  [" + $f.Status.ToUpper() + "] " + $f.Name) -ForegroundColor $fc
        if ($f.Remediation) { Write-Host ("        Fix: " + $f.Remediation) -ForegroundColor DarkGray }
    }
}
Write-Host ""

# --- Output folder and file names ---

try {
    if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null }
    $OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path
} catch {
    Write-Host ("Could not use output directory '" + $OutputDir + "': " + $_.Exception.Message) -ForegroundColor Red
    $OutputDir = (Get-Location).Path
}
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$baseName = if ($Demo) { "SecurityReport_demo_" + $stamp } else { "SecurityReport_" + $stamp }
$generatedAt = (Get-Date).ToString('o')

# --- Report model ---

$checkModels = @()
foreach ($group in $groups) {
    foreach ($r in $group.Checks) {
        $checkModels += [ordered]@{
            category    = $group.Title
            name        = $r.CheckName
            status      = $r.Status
            message     = $r.Message
            remediation = (Get-RemediationHint -Name $r.CheckName)
            controls    = (Get-ComplianceMapping -Name $r.CheckName)
        }
    }
}
# --- History: compare against the most recent earlier JSON report in the same folder ---

$history = $null
try {
    $previousFile = Get-ChildItem -LiteralPath $OutputDir -Filter 'SecurityReport_*.json' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($previousFile) {
        $prev = Get-Content -LiteralPath $previousFile.FullName -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        $prevMap = @{}
        foreach ($pc in @($prev.checks)) { if ($pc -and $pc.name) { $prevMap[[string]$pc.name] = [string]$pc.status } }
        $newIssues = @()
        $resolved = @()
        $stillOpen = @()
        $addedChecks = 0
        foreach ($cm in $checkModels) {
            $now = [string]$cm.status
            $checkName = [string]$cm.name
            if ($prevMap.ContainsKey($checkName)) {
                $before = $prevMap[$checkName]
                if ($now -ne 'Good' -and $before -eq 'Good') { $newIssues += [ordered]@{ name = $checkName; status = $now; previous = $before } }
                elseif ($now -eq 'Good' -and $before -ne 'Good') { $resolved += [ordered]@{ name = $checkName; previous = $before } }
                elseif ($now -ne 'Good') { $stillOpen += [ordered]@{ name = $checkName; status = $now } }
            } else {
                $addedChecks++
                if ($now -ne 'Good') { $newIssues += [ordered]@{ name = $checkName; status = $now; previous = 'not present' } }
            }
        }
        $history = [ordered]@{
            previousReport      = $previousFile.Name
            previousGeneratedAt = [string]$prev.generatedAt
            previousScore       = $prev.score
            currentScore        = $score
            scoreDelta          = ($score - [int]$prev.score)
            newIssues           = @($newIssues)
            resolved            = @($resolved)
            stillOpen           = @($stillOpen)
            addedChecks         = $addedChecks
        }
    }
} catch {
    $history = $null
}
Write-Host ""
if ($history) {
    Write-Host ("--- Changes since previous scan (" + $history.previousReport + ") ---") -ForegroundColor Cyan
    $deltaText = if ($history.scoreDelta -ge 0) { "+" + $history.scoreDelta } else { [string]$history.scoreDelta }
    Write-Host ("  Score: " + $history.previousScore + " -> " + $score + " (" + $deltaText + ")   new issues: " + @($history.newIssues).Count + "   resolved: " + @($history.resolved).Count + "   still open: " + @($history.stillOpen).Count) -ForegroundColor Gray
    foreach ($ni in @($history.newIssues)) { Write-Host ("  [NEW]      " + $ni.name + " (" + $ni.status + ")") -ForegroundColor Red }
    foreach ($rs in @($history.resolved)) { Write-Host ("  [RESOLVED] " + $rs.name) -ForegroundColor Green }
} else {
    Write-Host "No previous JSON report found in this folder - this scan is the baseline." -ForegroundColor DarkGray
}

# --- Optional safe remediation (-Fix) ---

if ($Fix) {
    Write-Host ""
    if ($Demo) {
        Write-Host "Demo mode: -Fix is ignored (no system changes)." -ForegroundColor Yellow
    } else {
        Write-Host "--- Applying safe fixes ---" -ForegroundColor Cyan
        $statusByName = @{}
        foreach ($r in $results) { $statusByName[[string]$r.CheckName] = [string]$r.Status }
        $safeFixes = @()
        if ($statusByName['SMBv1'] -and $statusByName['SMBv1'] -ne 'Good') {
            $safeFixes += @{ Name = 'SMBv1'; Description = 'Disable the SMBv1 protocol feature'; Action = { Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction Stop | Out-Null } }
        }
        if ($statusByName['SMB Signing and Encryption'] -and $statusByName['SMB Signing and Encryption'] -ne 'Good') {
            $safeFixes += @{ Name = 'SMB Signing and Encryption'; Description = 'Require SMB signing on client and server and encrypt SMB data'; Action = { Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -EncryptData $true -Force -ErrorAction Stop; Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force -ErrorAction Stop } }
        }
        if ($statusByName['Controlled Folder Access'] -and $statusByName['Controlled Folder Access'] -ne 'Good') {
            $safeFixes += @{ Name = 'Controlled Folder Access'; Description = 'Enable Controlled Folder Access'; Action = { Set-MpPreference -EnableControlledFolderAccess Enabled -ErrorAction Stop } }
        }
        if ($statusByName['Windows Defender (enhanced)'] -and $statusByName['Windows Defender (enhanced)'] -ne 'Good') {
            $safeFixes += @{ Name = 'Windows Defender (enhanced)'; Description = 'Enable PUA protection, advanced cloud protection and network protection'; Action = { Set-MpPreference -PUAProtection Enabled -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -EnableNetworkProtection Enabled -ErrorAction Stop } }
        }
        if ($statusByName['Remote Desktop (RDP)'] -and $statusByName['Remote Desktop (RDP)'] -ne 'Good') {
            $safeFixes += @{ Name = 'Remote Desktop (RDP)'; Description = 'Require Network Level Authentication and High encryption for RDP'; Action = { Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1 -ErrorAction Stop; Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name MinEncryptionLevel -Value 3 -ErrorAction Stop } }
        }
        $fixCount = 0
        if ($safeFixes.Count -eq 0) {
            Write-Host "  No safe automated fixes apply to the current findings." -ForegroundColor DarkGray
        }
        foreach ($fx in $safeFixes) {
            if ($PSCmdlet.ShouldProcess($fx.Name, $fx.Description)) {
                try {
                    & $fx.Action
                    $fixCount++
                    Write-Host ("  [FIXED] " + $fx.Name + ": " + $fx.Description) -ForegroundColor Green
                } catch {
                    Write-Host ("  [FAILED] " + $fx.Name + ": " + $_.Exception.Message) -ForegroundColor Red
                }
            }
        }
        if ($WhatIfPreference) {
            Write-Host "  WhatIf preview only - no changes were made." -ForegroundColor Yellow
        } else {
            Write-Host ("  Applied " + $fixCount + " fix(es). Re-run check.ps1 to see the updated score.") -ForegroundColor Green
        }
    }
}

# Reports are always written: -WhatIf only previews the -Fix remediation actions.
$WhatIfPreference = $false

$reportObject = [ordered]@{
    tool        = 'Windows-Security-Checks'
    author      = 'Joe Shenouda'
    website     = 'https://www.shenouda.nl'
    version     = $scriptVersion
    generatedAt = $generatedAt
    computer    = $hostName
    demo        = [bool]$Demo
    score       = $score
    grade       = $band.Grade
    rating      = $band.Label
    counts      = $counts
    categories  = $categorySummaries
    history     = $history
    checks      = $checkModels
}
$written = @()

# --- Text report ---

if ($Format -contains 'Text') {
    $textPath = Join-Path $OutputDir ($baseName + ".txt")
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("Security Report - " + (Get-Date -Format "yyyy/MM/dd HH:mm"))
    [void]$sb.AppendLine("Windows-Security-Checks - by Joe Shenouda - https://www.shenouda.nl")
    [void]$sb.AppendLine("=======================================")
    [void]$sb.AppendLine("Host:  " + $hostName)
    [void]$sb.AppendLine("Score: " + $score + "/100   Grade " + $band.Grade + " (" + $band.Label + ")")
    [void]$sb.AppendLine("Counts: " + $counts['Good'] + " good, " + $counts['Warning'] + " warning, " + $counts['Bad'] + " bad, " + $counts['Error'] + " error")
    if ($history) {
        [void]$sb.AppendLine("Changes since " + $history.previousReport + ": score " + $history.previousScore + " -> " + $score + ", new issues " + @($history.newIssues).Count + ", resolved " + @($history.resolved).Count)
        foreach ($ni in @($history.newIssues)) { [void]$sb.AppendLine("  [NEW]      " + $ni.name + " (" + $ni.status + ")") }
        foreach ($rs in @($history.resolved)) { [void]$sb.AppendLine("  [RESOLVED] " + $rs.name) }
    } else {
        [void]$sb.AppendLine("Changes: no previous report found - baseline scan.")
    }
    [void]$sb.AppendLine("")
    foreach ($group in $groups) {
        [void]$sb.AppendLine("[" + $group.Title + "]")
        foreach ($result in $group.Checks) {
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine("Check:  " + $result.CheckName)
            [void]$sb.AppendLine("Status: " + $result.Status)
            [void]$sb.AppendLine("Info:   " + $result.Message)
            $hint = Get-RemediationHint -Name $result.CheckName
            if ($hint -and $result.Status -ne 'Good') { [void]$sb.AppendLine("Fix:    " + $hint) }
            [void]$sb.AppendLine("---------------------------------------")
        }
        [void]$sb.AppendLine("")
    }
    [void]$sb.AppendLine("---------------------------------------")
    [void]$sb.AppendLine("Generated by Windows-Security-Checks - Joe Shenouda - https://www.shenouda.nl")
    try {
        Set-Content -Path $textPath -Value $sb.ToString() -Encoding UTF8 -ErrorAction Stop
        $written += $textPath
        Write-Host ("Text report saved to '" + $textPath + "'") -ForegroundColor Green
    } catch {
        Write-Host ("Failed to save text report: " + $_.Exception.Message) -ForegroundColor Red
    }
}

# --- JSON report ---

if ($Format -contains 'Json') {
    $jsonPath = Join-Path $OutputDir ($baseName + ".json")
    try {
        $reportObject | ConvertTo-Json -Depth 8 | Set-Content -Path $jsonPath -Encoding UTF8 -ErrorAction Stop
        $written += $jsonPath
        Write-Host ("JSON report saved to '" + $jsonPath + "'") -ForegroundColor Green
    } catch {
        Write-Host ("Failed to save JSON report: " + $_.Exception.Message) -ForegroundColor Red
    }
}

# --- CSV report ---

if ($Format -contains 'Csv') {
    $csvPath = Join-Path $OutputDir ($baseName + ".csv")
    try {
        $csvRows = foreach ($cm in $checkModels) {
            [PSCustomObject]@{
                Category    = $cm.category
                Check       = $cm.name
                Status      = $cm.status
                CIS         = if ($cm.controls) { $cm.controls.cis } else { '' }
                NIS2        = if ($cm.controls) { $cm.controls.nis2 } else { '' }
                ISO27001    = if ($cm.controls) { $cm.controls.iso27001 } else { '' }
                Message     = $cm.message
                Remediation = $cm.remediation
            }
        }
        $csvRows | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        $written += $csvPath
        Write-Host ("CSV report saved to '" + $csvPath + "'") -ForegroundColor Green
    } catch {
        Write-Host ("Failed to save CSV report: " + $_.Exception.Message) -ForegroundColor Red
    }
}

# --- SARIF 2.1.0 report ---

if ($Format -contains 'Sarif') {
    $sarifPath = Join-Path $OutputDir ($baseName + ".sarif")
    try {
        $sarifObj = ConvertTo-SarifReport -ReportObject $reportObject
        $sarifObj | ConvertTo-Json -Depth 10 | Set-Content -Path $sarifPath -Encoding UTF8 -ErrorAction Stop
        $written += $sarifPath
        Write-Host ("SARIF report saved to '" + $sarifPath + "'") -ForegroundColor Green
    } catch {
        Write-Host ("Failed to save SARIF report: " + $_.Exception.Message) -ForegroundColor Red
    }
}

# --- HTML report ---

if ($Format -contains 'Html') {
    $htmlPath = Join-Path $OutputDir ($baseName + ".html")
    $htmlTemplate = @'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Windows Security Report - by Joe Shenouda (shenouda.nl)</title>
<style>
:root{--bg:#0b1120;--card:#111a2e;--line:#1e2a44;--text:#e5e7eb;--muted:#94a3b8;--good:#22c55e;--warn:#f59e0b;--bad:#ef4444;--err:#a855f7;--accent:#38bdf8}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1060px;margin:0 auto;padding:28px 20px 60px}
header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:22px}
h1{margin:0;font-size:24px;letter-spacing:.2px}.sub{color:var(--muted);font-size:13px;margin-top:4px}
.tag{font-size:12px;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:4px 10px}
.demo{background:#3b2a00;color:#fbbf24;border-color:#78550a}
.grid{display:grid;grid-template-columns:280px 1fr;gap:18px}
@media(max-width:820px){.grid{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px}
.scorecard{text-align:center}
.ring{width:180px;height:180px;border-radius:50%;margin:8px auto 12px;display:flex;align-items:center;justify-content:center;background:conic-gradient(var(--sc) calc(var(--score)*3.6deg), #1f2937 0)}
.ring-inner{width:142px;height:142px;border-radius:50%;background:var(--card);display:flex;flex-direction:column;align-items:center;justify-content:center}
.ring-inner b{font-size:44px;line-height:1}.ring-inner span{color:var(--muted);font-size:12px}
.grade{font-size:15px;font-weight:600}
.chips{display:flex;gap:8px;flex-wrap:wrap;justify-content:center;margin-top:10px}
.chip{border-radius:999px;padding:4px 12px;font-size:13px;font-weight:600}
.c-good{background:#052e16;color:var(--good)}.c-warning{background:#3b2a00;color:var(--warn)}.c-bad{background:#3f0d0d;color:var(--bad)}.c-error{background:#2e1065;color:#c084fc}
.cats{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
.cat{background:#0e1628;border:1px solid var(--line);border-radius:12px;padding:10px 12px}
.cat b{font-size:13px;display:block;margin-bottom:6px}
.bar{height:7px;border-radius:6px;background:#1f2937;overflow:hidden}.bar i{display:block;height:100%;border-radius:6px}
.cat small{color:var(--muted);font-size:12px}
h2{font-size:16px;margin:24px 0 10px}
.prio{list-style:none;margin:0;padding:0;display:grid;gap:8px}
.prio li{border:1px solid var(--line);border-left:3px solid var(--warn);border-radius:10px;padding:10px 12px;background:#0e1628}
.prio li.bad{border-left-color:var(--bad)}.prio li.error{border-left-color:var(--err)}
.tools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:18px 0 12px}
.btn{border:1px solid var(--line);background:#0e1628;color:var(--text);border-radius:999px;padding:6px 14px;font-size:13px;cursor:pointer}
.btn.active{background:var(--accent);color:#04121f;border-color:var(--accent);font-weight:600}
input[type=search]{flex:1;min-width:180px;background:#0e1628;border:1px solid var(--line);color:var(--text);border-radius:999px;padding:7px 14px;font-size:14px;outline:none}
.group{margin-bottom:16px}
.group h3{font-size:14px;color:var(--muted);margin:0 0 8px;text-transform:uppercase;letter-spacing:.8px}
.row{display:grid;grid-template-columns:86px 210px 1fr;gap:10px;padding:9px 12px;border-bottom:1px solid var(--line);align-items:start}
.row:last-child{border-bottom:0}
.row .name{font-weight:600}
.row .msg{color:var(--muted);font-size:13.5px}
.fix{grid-column:2/4;font-size:13px;color:#7dd3fc;background:#082f49;border-radius:8px;padding:6px 10px;margin-top:2px}
.badge{display:inline-block;border-radius:6px;padding:2px 8px;font-size:11.5px;font-weight:700;letter-spacing:.4px}
.byline{font-size:12.5px;color:var(--muted);margin-top:4px}.byline a,footer a{color:var(--accent);text-decoration:none}footer a:hover{text-decoration:underline}@media print{body{background:#fff;color:#111}.byline{color:#444!important}.byline a,footer a{color:#075985!important}.card,.cat,.prio li,.btn,input{background:#fff!important;color:#111!important;border-color:#ccc!important}.fix{background:#f0f9ff!important;color:#075985!important}.tools{display:none}.ring-inner{background:#fff}.sub,footer,.cat small,.row .msg{color:#444!important}}
.hist{list-style:none;margin:0;padding:0;display:grid;gap:6px}.hist li{font-size:13px;border-radius:8px;padding:6px 10px;background:#0e1628;border:1px solid var(--line)}.hist li.new{border-left:3px solid var(--bad)}.hist li.res{border-left:3px solid var(--good)}.hist{margin-bottom:4px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div><h1>Windows Security Report</h1><div class="sub" id="sub"></div><div class="byline">Windows-Security-Checks &middot; by <a href="https://www.shenouda.nl" target="_blank" rel="noopener">Joe Shenouda</a> &middot; <a href="https://www.shenouda.nl" target="_blank" rel="noopener">shenouda.nl</a></div></div>
    <div><span class="tag" id="demo-tag"></span> <span class="tag">Windows-Security-Checks v__VER__</span> <button class="btn" onclick="window.print()">Print / Save PDF</button></div>
  </header>
  <div class="grid">
    <div class="card scorecard">
      <div class="ring" id="ring"><div class="ring-inner"><b id="score">0</b><span>out of 100</span></div></div>
      <div class="grade" id="grade"></div>
      <div class="chips" id="chips"></div>
    </div>
    <div>
      <div class="card"><h2 style="margin-top:0">Category scores</h2><div class="cats" id="cats"></div></div>
      <h2>Fix first</h2>
      <ul class="prio" id="prio"></ul>
    </div>
  </div>
  <div id="hist"></div>
  <div class="tools">
    <button class="btn active" id="f-all">All</button>
    <button class="btn" id="f-issues">Issues only</button>
    <button class="btn" id="f-bad">Bad</button>
    <button class="btn" id="f-warn">Warning</button>
    <select class="btn" id="f-fw" aria-label="Compliance framework"><option value="">All Frameworks</option><option value="cis">CIS</option><option value="nis2">NIS2</option><option value="iso27001">ISO 27001</option></select>
    <input type="search" id="q" placeholder="Search checks, messages, controls, fixes...">
    <label class="btn" style="cursor:pointer">Compare Baseline JSON<input type="file" id="base-file" accept=".json" style="display:none"></label>
    <button class="btn" id="dl-fix">Download Fix Plan (.ps1)</button>
  </div>
  <div id="list"></div>
  <footer id="foot"></footer>
</div>
<script>
const DATA = __REPORT_DATA__;
(function(){
  const S = {Good:['GOOD','c-good'],Warning:['WARNING','c-warning'],Bad:['BAD','c-bad'],Error:['ERROR','c-error']};
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const gen = new Date(DATA.generatedAt);
  document.getElementById('sub').textContent = DATA.computer + '  |  ' + gen.toLocaleString() + (DATA.demo ? '  |  DEMO DATA (not a real scan)' : '');
  const dt = document.getElementById('demo-tag');
  if (DATA.demo) { dt.textContent = 'DEMO'; dt.className = 'tag demo'; } else { dt.textContent = 'Windows 11'; }
  document.getElementById('score').textContent = DATA.score;
  document.getElementById('grade').textContent = 'Grade ' + DATA.grade + '  |  ' + DATA.rating;
  const ring = document.getElementById('ring');
  ring.style.setProperty('--score', DATA.score);
  ring.style.setProperty('--sc', DATA.score >= 80 ? '#22c55e' : (DATA.score >= 60 ? '#f59e0b' : '#ef4444'));
  document.getElementById('chips').innerHTML = ['Good','Warning','Bad','Error'].map(k => '<span class="chip ' + S[k][1] + '">' + DATA.counts[k] + ' ' + k + '</span>').join('');
  const dist = document.createElement('div');
  dist.style.cssText = 'display:flex;height:10px;border-radius:6px;overflow:hidden;margin:8px 0 12px;background:rgba(255,255,255,.08)';
  const distCols = {Good:'#22c55e', Warning:'#f59e0b', Bad:'#ef4444', Error:'#94a3b8'};
  dist.innerHTML = ['Good','Warning','Bad','Error'].map(k => '<i title="' + k + ': ' + DATA.counts[k] + '" style="flex:' + Math.max(0, DATA.counts[k]) + ';background:' + distCols[k] + ';display:block"></i>').join('');
  const chipsEl = document.getElementById('chips');
  if (chipsEl && chipsEl.parentNode) chipsEl.parentNode.insertBefore(dist, chipsEl.nextSibling);
  document.getElementById('cats').innerHTML = DATA.categories.map(c => {
    const col = c.score >= 80 ? '#22c55e' : (c.score >= 60 ? '#f59e0b' : '#ef4444');
    return '<div class="cat"><b>' + esc(c.title) + '</b><div class="bar"><i style="width:' + c.score + '%;background:' + col + '"></i></div><small>' + c.score + '/100  |  ' + (c.total - c.issues) + ' of ' + c.total + ' passed</small></div>';
  }).join('');
  const arr = v => Array.isArray(v) ? v : (v ? [v] : []);
  const hist = document.getElementById('hist');
  function renderHistory(h){
    if (!h) {
      hist.innerHTML = '<div class="card" style="margin-bottom:6px"><em>No previous report found in this folder - this scan is the baseline. Use "Compare Baseline JSON" to diff against any earlier report.</em></div>';
      return;
    }
    const d = h.scoreDelta >= 0 ? '+' + h.scoreDelta : String(h.scoreDelta);
    let hh = '<div class="card"><h2 style="margin-top:0">Changes since previous scan</h2><div class="sub" style="margin-bottom:8px">Previous report: ' + esc(h.previousReport) + ' &middot; score ' + esc(h.previousScore) + ' &rarr; ' + esc(h.currentScore) + ' (' + esc(d) + ')</div><ul class="hist">';
    if (!arr(h.newIssues).length && !arr(h.resolved).length) hh += '<li>No changes since the previous scan.</li>';
    arr(h.newIssues).forEach(n => { hh += '<li class="new">NEW: ' + esc(n.name) + ' (' + esc(n.status) + ')</li>'; });
    arr(h.resolved).forEach(r => { hh += '<li class="res">RESOLVED: ' + esc(r.name) + ' (was ' + esc(r.previous) + ')</li>'; });
    hh += '</ul></div>';
    hist.innerHTML = hh;
  }
  renderHistory(DATA.history);
  const rank = {Bad:0, Warning:1, Error:2};
  const issues = DATA.checks.filter(c => c.status !== 'Good').sort((a,b) => rank[a.status] - rank[b.status]);
  const prio = document.getElementById('prio');
  if (!issues.length) prio.innerHTML = '<li>No issues found. Excellent posture!</li>';
  else prio.innerHTML = issues.slice(0,5).map(c => '<li class="' + c.status.toLowerCase() + '"><span class="badge ' + S[c.status][1] + '">' + S[c.status][0] + '</span> <b>' + esc(c.name) + '</b> - ' + esc(c.message) + (c.remediation ? '<div class="fix">Fix: ' + esc(c.remediation) + '</div>' : '') + '</li>').join('');
  const list = document.getElementById('list');
  let filterMode = 'all', fwMode = '', query = '';
  const filterBtns = [['f-all','all'],['f-issues','issues'],['f-bad','bad'],['f-warn','warning']];
  function setFilter(mode){
    filterMode = mode;
    filterBtns.forEach(([id,m]) => document.getElementById(id).classList.toggle('active', m === mode));
    draw();
  }
  function draw(){
    const q = query.toLowerCase();
    let html = '', shown = 0;
    const cats = [];
    DATA.checks.forEach(c => { if (cats.indexOf(c.category) < 0) cats.push(c.category); });
    for (const cat of cats) {
      const items = DATA.checks.filter(c => c.category === cat).filter(c => {
        const ctrlText = c.controls ? [c.controls.cis, c.controls.nis2, c.controls.iso27001].join(' ') : '';
        const statusOk = filterMode === 'all' || (filterMode === 'issues' && c.status !== 'Good') || (filterMode === 'bad' && c.status === 'Bad') || (filterMode === 'warning' && c.status === 'Warning');
        const fwOk = !fwMode || Boolean(c.controls && c.controls[fwMode]);
        return statusOk && fwOk && (!q || (c.name + ' ' + c.message + ' ' + (c.remediation || '') + ' ' + ctrlText).toLowerCase().indexOf(q) >= 0);
      });
      if (!items.length) continue;
      shown += items.length;
      html += '<div class="group"><h3>' + esc(cat) + '</h3><div class="card" style="padding:0;overflow:hidden">' + items.map(c => {
        const ctrl = c.controls ? '<div class="sub" style="margin-top:4px;font-size:12px">' + esc([c.controls.cis, c.controls.nis2, c.controls.iso27001].filter(Boolean).join(' / ')) + '</div>' : '';
        const copyBtn = (c.status !== 'Good' && c.remediation) ? ' <button class="btn copy-fix" data-fix="' + esc(c.remediation) + '" style="padding:2px 8px;font-size:11px;margin-left:6px">Copy Fix</button>' : '';
        return '<div class="row"><div><span class="badge ' + S[c.status][1] + '">' + S[c.status][0] + '</span></div><div class="name">' + esc(c.name) + ctrl + '</div><div class="msg">' + esc(c.message) + ((c.status !== 'Good' && c.remediation) ? '<div class="fix">Fix: ' + esc(c.remediation) + copyBtn + '</div>' : '') + '</div></div>';
      }).join('') + '</div></div>';
    }
    list.innerHTML = html || '<div class="card">No checks match this filter.</div>';
    list.querySelectorAll('.copy-fix').forEach(btn => {
      btn.onclick = function(){
        if (navigator.clipboard) navigator.clipboard.writeText(btn.dataset.fix || '');
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = 'Copy Fix'; }, 1200);
      };
    });
    document.getElementById('foot').innerHTML = shown + ' of ' + DATA.checks.length + ' checks shown  |  generated ' + gen.toLocaleString() + '  |  Windows-Security-Checks v' + DATA.version + (DATA.demo ? '  |  demo data' : '') + '<br>Created by <a href="https://www.shenouda.nl" target="_blank" rel="noopener">Joe Shenouda</a> &middot; <a href="https://www.shenouda.nl" target="_blank" rel="noopener">shenouda.nl</a>';
  }
  filterBtns.forEach(([id,m]) => { document.getElementById(id).onclick = () => setFilter(m); });
  document.getElementById('f-fw').onchange = e => { fwMode = e.target.value; draw(); };
  document.getElementById('q').oninput = e => { query = e.target.value; draw(); };
  document.getElementById('base-file').onchange = function(e){
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    f.text().then(txt => {
      const prev = JSON.parse(txt);
      const pm = {};
      (prev.checks || []).forEach(c => { pm[c.name] = c.status; });
      const newIssues = [], resolved = [];
      (DATA.checks || []).forEach(c => {
        const ps = pm[c.name] || 'Missing';
        if (c.status !== 'Good' && (ps === 'Good' || ps === 'Missing')) newIssues.push({name:c.name, status:c.status});
        else if (c.status === 'Good' && ps !== 'Good' && ps !== 'Missing') resolved.push({name:c.name, previous:ps});
      });
      renderHistory({previousReport: f.name, previousScore: prev.score || 0, currentScore: DATA.score, scoreDelta: DATA.score - (prev.score || 0), newIssues, resolved});
    }).catch(() => {});
  };
  document.getElementById('dl-fix').onclick = function(){
    const lines = ['#Requires -RunAsAdministrator', '# Windows-Security-Checks Hardening Plan for ' + DATA.computer, '# Preview safe fixes first: .\\check.ps1 -Fix -WhatIf', ''];
    issues.forEach(c => { lines.push('# [' + c.status.toUpperCase() + '] ' + c.name); if (c.remediation) lines.push('# Fix: ' + c.remediation); lines.push(''); });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([lines.join('\n')], {type:'text/plain'}));
    a.download = 'hardening_plan_' + (DATA.computer || 'host') + '.ps1';
    a.click();
  };
  draw();
})();
</script>
</body>
</html>
'@
    try {
        $jsonForHtml = (($reportObject | ConvertTo-Json -Depth 8 -Compress) -replace '</', '<\/')
        $html = $htmlTemplate.Replace('__REPORT_DATA__', $jsonForHtml).Replace('__VER__', $scriptVersion)
        Set-Content -Path $htmlPath -Value $html -Encoding UTF8 -ErrorAction Stop
        $written += $htmlPath
        Write-Host ("HTML report saved to '" + $htmlPath + "'") -ForegroundColor Green
        if ($OpenReport) { Start-Process $htmlPath }
    } catch {
        Write-Host ("Failed to save HTML report: " + $_.Exception.Message) -ForegroundColor Red
    }
}

if (-not $NoPause) { Read-Host "Press Enter to exit..." }
