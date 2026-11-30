# Windows-Security-Checks
# Security posture checks for Windows 11.
# Run from an elevated PowerShell session.

# --- Administrator check ---

if (-NOT ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Administrator privileges are required for this script. Please run the script as an Administrator." -ForegroundColor Red
    Read-Host "Press Enter to exit..."
    exit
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

        $manufacturer = $tpm.ManufacturerVersion
        $isVersionTwo = ($manufacturer -match '^(2\.|id:') -or ($tpm.ManufacturerId -eq 'id:00001000' -and $tpm.ManufacturerVersion -match '^[0-9]+\.[0-9]+')

        if (-not $tpm.TpmEnabled -or -not $tpm.TpmActivated) {
            return New-SecurityCheck -CheckName 'TPM' -Status 'Warning' -Message "The TPM is present and ready but not fully activated (enabled: $($tpm.TpmEnabled), activated: $($tpm.TpmActivated))."
        }

        if (-not $isVersionTwo) {
            return New-SecurityCheck -CheckName 'TPM' -Status 'Bad' -Message "The TPM reports manufacturer version '$manufacturer', which is not TPM 2.0. Windows 11 requires TPM 2.0."
        }

        return New-SecurityCheck -CheckName 'TPM' -Status 'Good' -Message "TPM 2.0 is present, ready and activated (version $manufacturer)."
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
        $guestEnabled = (Get-LocalUser -Name 'Guest' -ErrorAction Stop).Enabled

        if ($guestEnabled) {
            return New-SecurityCheck -CheckName 'Guest Account' -Status 'Bad' -Message 'The Guest account is enabled. Disable it unless it is required.'
        }

        return New-SecurityCheck -CheckName 'Guest Account' -Status 'Good' -Message 'The Guest account is disabled.'
    } catch {
        return New-SecurityCheck -CheckName 'Guest Account' -Status 'Bad' -Message "Could not verify the Guest account. Error: $($_.Exception.Message)"
    }
}

function Get-NetworkSharingStatus {
    try {
        $smbShare = Get-SmbShare -ErrorAction Stop | Where-Object { -not $_.Special }

        if ($smbShare) {
            $shareNames = ($smbShare | ForEach-Object { $_.Name }) -join ', '
            return New-SecurityCheck -CheckName 'Network Sharing' -Status 'Bad' -Message "Non-administrative shares are present: $shareNames. Remove them or restrict them with share permissions."
        }

        return New-SecurityCheck -CheckName 'Network Sharing' -Status 'Good' -Message 'No administrative shares were found.'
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
        $serverConfig = Get-SmbServerConfiguration -ErrorAction Stop
        $clientConfig = Get-SmbClientConfiguration -ErrorAction Stop

        $findings = @()

        if (-not $serverConfig.EnableSecuritySignature) {
            $findings += 'the server does not require SMB signing'
        }

        if (-not $serverConfig.EnableSMBEncryption) {
            $findings += 'SMB encryption is not enabled on the server'
        }

        if (-not $clientConfig.EnableSecuritySignature) {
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

function Get-AuditPolicyStatus {
    try {
        $auditPolicy = auditpol.exe /get /category:"Logon/Logoff"

        if ($auditPolicy -match 'Success and Failure') {
            return New-SecurityCheck -CheckName 'Audit Policy (Logon/Logoff)' -Status 'Good' -Message 'Audit policy for Logon/Logoff is configured for "Success and Failure".'
        }

        if ($auditPolicy -match 'Success' -or $auditPolicy -match 'Failure') {
            return New-SecurityCheck -CheckName 'Audit Policy (Logon/Logoff)' -Status 'Warning' -Message 'Audit policy for Logon/Logoff is not configured for both Success and Failure.'
        }

        return New-SecurityCheck -CheckName 'Audit Policy (Logon/Logoff)' -Status 'Bad' -Message 'Audit policy for Logon/Logoff is not configured.'
    } catch {
        return New-SecurityCheck -CheckName 'Audit Policy (Logon/Logoff)' -Status 'Error' -Message "Could not retrieve Audit Policy status. Error: $($_.Exception.Message)"
    }
}

# --- Main script ---

Write-Host "Running Windows Security Checks..." -ForegroundColor Cyan

$coreChecks = @(
    Get-SecureBootStatus
    Get-MemoryIntegrityStatus
    Get-CredentialGuardStatus
    Get-TpmStatus
    Get-BitLockerStatus
    Get-UACStatus
)

$protectionChecks = @(
    Get-DefenderStatus
    Get-DefenderEnhancedStatus
    Get-ASRStatus
    Get-ControlledFolderAccessStatus
    Get-FirewallStatus
    Get-WindowsUpdateStatus
)

$accessChecks = @(
    Get-GuestAccountStatus
    Get-NetworkSharingStatus
    Get-RDPStatus
    Get-LAPSStatus
    Get-WindowsHelloStatus
)

$hardeningChecks = @(
    Get-ExecutionPolicyStatus
    Get-SMBv1Status
    Get-SMBSigningStatus
    Get-AuditPolicyStatus
)

$groups = @(
    @{ Title = 'Core platform security'; Checks = $coreChecks },
    @{ Title = 'Protection'; Checks = $protectionChecks },
    @{ Title = 'Access control'; Checks = $accessChecks },
    @{ Title = 'Policy and hardening'; Checks = $hardeningChecks }
)

$results = @()
foreach ($group in $groups) {
    $results += $group.Checks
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

# --- Report generation ---

$reportContent = @"
Security Report - $(Get-Date -Format "yyyy/MM/dd HH:mm")
=======================================

"@

foreach ($group in $groups) {
    $reportContent += @"
[$($group.Title)]
"@

    foreach ($result in $group.Checks) {
        $reportContent += @"

Check:  $($result.CheckName)
Status: $($result.Status)
Info:   $($result.Message)
---------------------------------------
"@
    }

    $reportContent += @"

"@
}

$outputFile = "SecurityReport_$(Get-Date -Format yyyyMMdd_HHmmss).txt"
try {
    Set-Content -Path $outputFile -Value $reportContent -ErrorAction Stop
    Write-Host ("Security report saved to '" + $outputFile + "'") -ForegroundColor Green
} catch {
    Write-Host ("Failed to save security report to '" + $outputFile + "'. Error: " + $_.Exception.Message) -ForegroundColor Red
}

Read-Host "Press Enter to exit..."
