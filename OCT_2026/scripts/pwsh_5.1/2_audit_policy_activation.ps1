<#
.SYNOPSIS
    Verifies that the baseline audit policy is active: shows the STIG values, the non-system policies CiTool.exe
    reports, and the recent Event 3099 (policy refreshed and activated).

.DESCRIPTION
    Step 2 (verification) of the single-device flow: run right after 1_compile_and_deploy.ps1.

    Windows PowerShell 5.1 edition: run it in an elevated "Windows PowerShell" console or ISE. The code has no
    edition-specific parts and is the same as the PowerShell 7 copy in OCT_2026/scripts.

    It shows:
      1. Win32_DeviceGuard values as 0 (OFF), 1 (AUDIT) or 2 (ENFORCING). Expect UMCI (V-243451) = 1; KMCI (V-243450) = 1
         on a clean OS, or 2 when Microsoft platform policies already enforce kernel mode.
      2. The non-system policies from CiTool.exe --list-policies. Expect PAW-WDAC-Audit-Baseline at the version script 1
         printed, with IsAuthorized True. IsEnforced True means the policy is active, not that it is in enforce mode.
      3. Up to 5 Event 3099 entries from the last 10 minutes in Microsoft-Windows-CodeIntegrity/Operational. The query is
         tried up to 5 times, 2 seconds apart, because the event can arrive a moment after script 1 finishes. No event
         gives a warning, not an error.

    Read-only: it changes nothing, takes no parameters and has no Y/N prompt.

.EXAMPLE
    .\2_audit_policy_activation.ps1
    Shows the STIG values, the custom policies CiTool reports and the latest Event 3099 after script 1.

.OUTPUTS
    Formatted console output only.

.NOTES
    File:      2_audit_policy_activation.ps1
    Step:      2 (Phase 2 - Baseline Audit Policy), after 1_compile_and_deploy.ps1
    Authors:   dcodev1702
    Created:   2026-10-22
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 (no edition-specific code), elevated session like every step of the flow (the
               script does not check it), CiTool.exe
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/scripts/pwsh_5.1)

    After this script: reboot, then run every application the device needs (Step 3).

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/README.md
#>

# 1. Stage 1 STIG Check - Expect UMCI = 1 (Audit Mode). KMCI reads 1 on a clean OS, or stays 2 if Microsoft platform
#    policies (e.g. the vulnerable driver blocklist) already enforced kernel mode at pre-flight.
#    0 = OFF, 1 = AUDIT, 2 = ENFORCING (only 2 passes); 7_DISA_STIG_CHECK.ps1 shows which policies produce the values.
$CiMode = @{ 0 = 'OFF'; 1 = 'AUDIT'; 2 = 'ENFORCING' }
# Calculated properties print each value as "<number> (<meaning>) - <STIG finding>"
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
    Format-List @{ n = 'CodeIntegrityPolicyEnforcementStatus'; e = { '{0} ({1}) - V-243450' -f $_.CodeIntegrityPolicyEnforcementStatus, $CiMode[[int]$_.CodeIntegrityPolicyEnforcementStatus] } },
                @{ n = 'UsermodeCodeIntegrityPolicyEnforcementStatus'; e = { '{0} ({1}) - V-243451' -f $_.UsermodeCodeIntegrityPolicyEnforcementStatus, $CiMode[[int]$_.UsermodeCodeIntegrityPolicyEnforcementStatus] } }

# 2. Verify CiTool shows PAW-WDAC-Audit-Baseline loaded and authorized
#    Microsoft's built-in policies (IsSystemPolicy) are hidden; IsEnforced = True means active, not enforce mode
(& "$env:SystemRoot\System32\CiTool.exe" --list-policies -json | ConvertFrom-Json).Policies |
    Where-Object { -not $_.IsSystemPolicy } |
    Format-List PolicyID, BasePolicyID, FriendlyName, Version, VersionString, IsEnforced, IsAuthorized

# 3. Confirm Event ID 3099 (Policy Loaded) in the CodeIntegrity Operational log
#    (retried for ~10 seconds: run straight after script 1, the event may not be flushed to the log yet)
$Events3099 = @()
for ($Try = 1; $Try -le 5 -and $Events3099.Count -eq 0; $Try++) {
    $Events3099 = @(Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-CodeIntegrity/Operational'
        Id        = 3099
        StartTime = (Get-Date).AddMinutes(-10)
    } -MaxEvents 5 -ErrorAction SilentlyContinue)
    if ($Events3099.Count -eq 0) { Start-Sleep -Seconds 2 }
}
if ($Events3099.Count -eq 0) { Write-Warning 'No Event 3099 in the last 10 minutes. If script 1 ran earlier than that, query a wider window; otherwise re-run script 1.' }
$Events3099 | Select-Object TimeCreated, Id, Message | Format-List
