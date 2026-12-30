# Windows 11 STIG Remediation Report

Script: [remediate-10-stigs.ps1](remediate-10-stigs.ps1)

## Summary

I remediated 10 failed DISA STIG findings on a Windows 11 virtual machine using PowerShell, then verified the results with a second Tenable scan. All 10 now pass, and 3 related findings were resolved by the same changes.

| Item | Detail |
| --- | --- |
| System | vm-81812-10Stigs-SEJ (10.0.0.14), Azure lab VM |
| Benchmark | DISA Microsoft Windows 11 STIG v2r11 |
| Scanner | Tenable Vulnerability Management, scan STIGS-Implementation-SEJ |
| Baseline scan | December 29, 2026, 7:47 AM ET |
| Verification scan | December 29, 2026, 7:27 PM ET |

| Result | Before | After |
| --- | --- | --- |
| Passed | 98 | 111 |
| Failed | 149 | 136 |
| Warning | 11 | 11 |

| # | STIG ID | CAT | Finding | Before | After |
| --- | --- | --- | --- | --- | --- |
| 1 | WN11-CC-000315 | I | Always install with elevated privileges | Failed | Passed |
| 2 | WN11-SO-000205 | I | LAN Manager authentication level | Failed | Passed |
| 3 | WN11-SO-000150 | I | Anonymous enumeration of shares | Failed | Passed |
| 4 | WN11-CC-000190 | I | Autoplay on all drives | Failed | Passed |
| 5 | WN11-CC-000345 | I | WinRM service Basic authentication | Failed | Passed |
| 6 | WN11-CC-000038 | II | WDigest authentication | Failed | Passed |
| 7 | WN11-SO-000120 | II | SMB server packet signing | Failed | Passed |
| 8 | WN11-AC-000010 | II | Account lockout threshold | Failed | Passed |
| 9 | WN11-CC-000326 | II | PowerShell script block logging | Failed | Passed |
| 10 | WN11-AU-000050 | II | Process creation auditing | Failed | Passed |

**Also resolved (all CAT II):** WN11-AC-000005 (lockout duration) and WN11-AC-000015 (lockout counter reset) through fix 8, and WN11-SO-000030 (audit policy subcategories) through fix 10.

## Method

1. Ran a baseline compliance scan and recorded the failed findings.
2. Selected 10 findings, favoring CAT I (highest severity) and common attack paths.
3. Limited inbound RDP on the VM’s network security group before changing the lockout policy.
4. Applied each fix separately in an elevated PowerShell ISE session.
5. Rescanned and compared every finding between the two scans. No finding went from passed to failed.

The registry fixes use this helper function:

```powershell
function Set-Stig {
    param([string]$Path, [string]$Name, [int]$Value)
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
```

## 1. WN11-CC-000315: Always install with elevated privileges

**Severity:** CAT I (V-253411)

**Risk:** A standard user could run an installer package with SYSTEM rights and take full control of the machine.

**Fix:**

```powershell
Set-Stig 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0
```

**Result:** Failed before, Passed after.

**Evidence:**

![CC-000315 before](screenshots/CC-000315-before.png)
![CC-000315 command output](screenshots/CC-000315-command.png)
![CC-000315 after](screenshots/CC-000315-after.png)

**Rollback:** Restore the previous value, or remove it if it did not exist before.

## 2. WN11-SO-000205: LAN Manager authentication level

**Severity:** CAT I (V-253462)

**Risk:** LM and NTLMv1 responses are weak and can be cracked or abused if captured.

**Fix:** Send NTLMv2 only, and refuse LM and NTLM.

```powershell
Set-Stig $lsa 'LmCompatibilityLevel' 5
```

**Result:** Failed before, Passed after.

**Evidence:**

![SO-000205 before](screenshots/SO-000205-before.png)
![SO-000205 command output](screenshots/SO-000205-command.png)
![SO-000205 after](screenshots/SO-000205-after.png)

**Rollback:** Restore the previous value or remove it. Older devices that only support NTLMv1 would need checking first in production.

## 3. WN11-SO-000150: Anonymous enumeration of shares

**Severity:** CAT I (V-253454)

**Risk:** An attacker without credentials could list accounts and shares to plan the next step.

**Fix:**

```powershell
Set-Stig $lsa 'RestrictAnonymous' 1
```

**Result:** Failed before, Passed after.

**Evidence:**

![SO-000150 before](screenshots/SO-000150-before.png)
![SO-000150 command output](screenshots/SO-000150-command.png)
![SO-000150 after](screenshots/SO-000150-after.png)

**Rollback:** Restore the previous value.

## 4. WN11-CC-000190: Autoplay on all drives

**Severity:** CAT I (V-253388)

**Risk:** Inserting removable media could launch malicious content.

**Fix:**

```powershell
Set-Stig 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
```

**Result:** Failed before, Passed after.

**Evidence:**

![CC-000190 before](screenshots/CC-000190-before.png)
![CC-000190 command output](screenshots/CC-000190-command.png)
![CC-000190 after](screenshots/CC-000190-after.png)

**Rollback:** Restore the previous value, or remove it if it did not exist before.

## 5. WN11-CC-000345: WinRM service Basic authentication

**Severity:** CAT I (V-253418)

**Risk:** Basic authentication can expose the credentials used for remote management.

**Fix:**

```powershell
Set-Stig 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowBasic' 0
```

**Result:** Failed before, Passed after.

**Evidence:**

![CC-000345 before](screenshots/CC-000345-before.png)
![CC-000345 command output](screenshots/CC-000345-command.png)
![CC-000345 after](screenshots/CC-000345-after.png)

**Rollback:** Restore the previous value or remove it. Check for management tools that rely on Basic authentication.

## 6. WN11-CC-000038: WDigest authentication

**Severity:** CAT II (V-253358)

**Risk:** WDigest can keep cleartext passwords in memory, where credential theft tools such as Mimikatz can read them.

**Fix:**

```powershell
Set-Stig 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest' 'UseLogonCredential' 0
```

**Result:** Failed before, Passed after.

**Evidence:**

![CC-000038 before](screenshots/CC-000038-before.png)
![CC-000038 command output](screenshots/CC-000038-command.png)
![CC-000038 after](screenshots/CC-000038-after.png)

**Rollback:** Restore the previous value, or remove it if it did not exist before.

## 7. WN11-SO-000120: SMB server packet signing

**Severity:** CAT II (V-253451)

**Risk:** Unsigned SMB traffic can be tampered with or relayed.

**Fix:**

```powershell
Set-Stig 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' 'RequireSecuritySignature' 1
```

**Result:** Failed before, Passed after.

**Evidence:**

![SO-000120 before](screenshots/SO-000120-before.png)
![SO-000120 command output](screenshots/SO-000120-command.png)
![SO-000120 after](screenshots/SO-000120-after.png)

**Rollback:** Restore the previous value. Clients that cannot sign would be refused while the fix is in place.

## 8. WN11-AC-000010: Account lockout threshold

**Severity:** CAT II (V-253298)

**Risk:** Too many allowed attempts make password guessing easier.

**Fix:** Lock after 3 bad attempts, for 15 minutes.

```powershell
net accounts /lockoutthreshold:3 /lockoutwindow:15 /lockoutduration:15
```

**Result:** Failed before, Passed after. This also resolved AC-000005 and AC-000015.

**Evidence:**

![AC-000010 before](screenshots/AC-000010-before.png)
![AC-000010 command output](screenshots/AC-000010-command.png)
![AC-000010 after](screenshots/AC-000010-after.png)

**Rollback:** Reapply the previous threshold, window and duration with net accounts. On an exposed system, attackers can trigger lockouts, so restrict remote access first.

## 9. WN11-CC-000326: PowerShell script block logging

**Severity:** CAT II (V-253414)

**Risk:** Without it, investigators may not see what a malicious script actually ran.

**Fix:**

```powershell
Set-Stig 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
```

**Result:** Failed before, Passed after.

**Evidence:**

![CC-000326 before](screenshots/CC-000326-before.png)
![CC-000326 command output](screenshots/CC-000326-command.png)
![CC-000326 after](screenshots/CC-000326-after.png)

**Rollback:** Restore the previous value, or remove it if it did not exist before.

## 10. WN11-AU-000050: Process creation auditing

**Severity:** CAT II (V-253312)

**Risk:** Without process creation events (Event ID 4688), attacker activity is harder to detect and trace.

**Fix:**

```powershell
Set-Stig $lsa 'SCENoApplyLegacyAuditPolicy' 1
auditpol /set /subcategory:"Process Creation" /success:enable
```

**Result:** Failed before, Passed after. This also resolved SO-000030.

**Evidence:**

![AU-000050 before](screenshots/AU-000050-before.png)
![AU-000050 command output](screenshots/AU-000050-command.png)
![AU-000050 after](screenshots/AU-000050-after.png)

**Rollback:** Restore the previous registry value and, if auditing was off before, run auditpol with /success:disable.

## Next steps

- Add command line data to process creation events (WN11-CC-000066) so Event ID 4688 is more useful.
- Re-enable the host firewall (WN11-00-000135) with rules that still allow the scanner.
- In production, deploy these settings through Group Policy or Intune, after testing for compatibility.
