<#
.SYNOPSIS
    Verifies the multiple-policy layout after enforcement: the .cip files in CiPolicies\Active, no legacy SiPolicy.p7b, the
    CiTool inventory of non-system policies, and the most recent Event 3099 (policy activated).

.DESCRIPTION
    Step 8.2 of the single-device App Control for Business (WDAC) flow, run after 6_enforce_policy.ps1 and
    7_DISA_STIG_CHECK.ps1. Three read-only checks, printed one after the other:

    1. Lists the *.cip files in %SystemRoot%\System32\CodeIntegrity\CiPolicies\Active (expect {PolicyID}.cip of this
       policy) and tests for the legacy single-policy file %SystemRoot%\System32\CodeIntegrity\SiPolicy.p7b (expect False).
    2. Shows every non-system policy from CiTool.exe --list-policies -json (expect PAW-WDAC-Enforced at the version script 6
       printed, with IsEnforced and IsAuthorized True). In CiTool, IsEnforced means the policy is active, not enforce mode.
    3. Shows up to 5 Event 3099 records ("Refreshed and activated Code Integrity policy") from
       Microsoft-Windows-CodeIntegrity/Operational in the last 15 minutes.

    It changes nothing and has no parameters. Run it within 15 minutes of 6_enforce_policy.ps1 to see its 3099 event.

.EXAMPLE
    .\8_validate_multipolicy_layout.ps1
    Shows the active .cip files, SiPolicy.p7b = False, the CiTool inventory and the recent 3099 activation events.

.NOTES
    File:      8_validate_multipolicy_layout.ps1
    Step:      8.2 - verify the multiple-policy layout (after 7_DISA_STIG_CHECK.ps1); next: reboot and Steps 8.3 / 8.4
    Authors:   dcodev1702
    Created:   2026-10-22
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 edition (same code as the PowerShell 7 copy), elevated "Windows PowerShell" console
               or ISE (elevation is not checked by the script). CiTool.exe (Windows 11 22H2 or later). No modules.
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/scripts/pwsh_5.1)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/README.md
#>

# 1. Confirm the active multi-policy binary exists under CiPolicies\Active\{PolicyID}.cip (and no legacy SiPolicy.p7b exists)
Get-ChildItem -LiteralPath "$env:SystemRoot\System32\CodeIntegrity\CiPolicies\Active" -Filter '*.cip' -ErrorAction Stop |
    Select-Object Name, Length, LastWriteTime
Test-Path "$env:SystemRoot\System32\CodeIntegrity\SiPolicy.p7b"   # Expect: False

# 2. Confirm CiTool reports PAW-WDAC-Enforced (the version script 6 stamped) with IsEnforced = True and IsAuthorized = True
#    (IsEnforced = loaded and active; the audit/enforce mode is what Win32_DeviceGuard reports in script 7)
(& "$env:SystemRoot\System32\CiTool.exe" --list-policies -json | ConvertFrom-Json).Policies |
    Where-Object { -not $_.IsSystemPolicy } |
    Format-List PolicyID, BasePolicyID, FriendlyName, Version, VersionString, IsEnforced, IsAuthorized

# 3. Confirm Event ID 3099 logged the activation of PAW-WDAC-Enforced
#    (last 15 minutes, newest 5; no output when script 6 ran earlier than that)
Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-CodeIntegrity/Operational'
    Id        = 3099
    StartTime = (Get-Date).AddMinutes(-15)
} -MaxEvents 5 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, Message | Format-List
