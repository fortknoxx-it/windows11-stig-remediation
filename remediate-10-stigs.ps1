#Requires -RunAsAdministrator
# Windows 11 STIG remediation, 10 findings. Snapshot the VM first.
# Run one numbered section at a time (select it in PowerShell ISE, press F8), or run the whole file.
# Run the helper function below first.

function Set-Stig {
    param([string]$Path, [string]$Name, [int]$Value)
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
    "{0} = {1}" -f $Name, (Get-ItemProperty -Path $Path -Name $Name).$Name
}

$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'

# 1. WN11-CC-000315 - Disable 'Always install with elevated privileges'
Set-Stig 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0

# 2. WN11-SO-000205 - NTLMv2 only, refuse LM and NTLM
Set-Stig $lsa 'LmCompatibilityLevel' 5

# 3. WN11-SO-000150 - Restrict anonymous enumeration of shares
Set-Stig $lsa 'RestrictAnonymous' 1

# 4. WN11-CC-000190 - Disable Autoplay on all drives
Set-Stig 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255

# 5. WN11-CC-000345 - WinRM service must not use Basic authentication
Set-Stig 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowBasic' 0

# 6. WN11-CC-000038 - Disable WDigest (no cleartext credentials in memory)
Set-Stig 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest' 'UseLogonCredential' 0

# 7. WN11-SO-000120 - SMB server must require packet signing
Set-Stig 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' 'RequireSecuritySignature' 1

# 8. WN11-AC-000010 - Lock out after 3 bad logons
#    The 15-minute settings also address WN11-AC-000005 and WN11-AC-000015
net accounts /lockoutthreshold:3 /lockoutwindow:15 /lockoutduration:15
net accounts

# 9. WN11-CC-000326 - PowerShell script block logging
Set-Stig 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1

# 10. WN11-AU-000050 - Audit successful process creation
#     The first line makes subcategory settings take priority (also WN11-SO-000030)
Set-Stig $lsa 'SCENoApplyLegacyAuditPolicy' 1
auditpol /set /subcategory:"Process Creation" /success:enable
auditpol /get /subcategory:"Process Creation"
