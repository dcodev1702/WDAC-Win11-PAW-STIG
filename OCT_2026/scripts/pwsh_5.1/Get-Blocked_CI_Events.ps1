<#
.SYNOPSIS
    Shows the newest App Control block events (CodeIntegrity Event 3077) from the last 15 minutes.

.DESCRIPTION
    Quick check for Steps 8.3 and 8.4 of the single-device App Control for Business (WDAC) flow. After the policy is
    enforced, test the approved applications or launch the block-test app, then run this script to see what was blocked.

    It reads Microsoft-Windows-CodeIntegrity/Operational, Event 3077 (a file was blocked by an enforced policy), from the
    last 15 minutes, and shows the newest 10 events (TimeCreated, Id, Message). No events means no output.

    Read-only, no parameters. For a CSV / Markdown record with file, signer and hashes, use
    Export-CIEventEvidence.ps1 -EventId 3077 instead.

.EXAMPLE
    .\Get-Blocked_CI_Events.ps1
    Lists up to 10 Event 3077 blocks from the last 15 minutes, newest first.

.NOTES
    File:      Get-Blocked_CI_Events.ps1
    Step:      8.3 / 8.4 - positive and negative test after enforcement (6_enforce_policy.ps1)
    Authors:   dcodev1702
    Created:   2026-10-22
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 edition (same code as the PowerShell 7 copy), elevated "Windows PowerShell" console
               or ISE (elevation is not checked by the script). No modules.
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/scripts/pwsh_5.1)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/README.md
#>

# Enforced blocks (3077) from the last 15 minutes; Get-WinEvent returns the newest first, so -MaxEvents keeps the newest 10.
# SilentlyContinue: "no events found" is reported as an error by Get-WinEvent and simply means nothing was blocked.
Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-CodeIntegrity/Operational'
    Id        = 3077
    StartTime = (Get-Date).AddMinutes(-15)
} -MaxEvents 10 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, Message | Format-List
