<#
.SYNOPSIS
    Screens the merged audit policy: counts the new CodeIntegrity Event 3076 records since the screening window started and,
    when the screening is clean, prepares C:\WDAC\Source\Base-Enforce.xml for the App Control Policy Wizard.

.DESCRIPTION
    Step 5 (screening) of the single-device App Control for Business (WDAC) flow. Run it AFTER
    4_merge_audit_base_and_events_policies.ps1, a reboot, and a run of every application the device needs.

    - Reads the start of the screening window from C:\WDAC\Events\ScreenStart.txt (written by script 4), unless a
      $ScreenStart variable is already set in the session.
    - Lists every Event 3076 (audit: would have been blocked) in Microsoft-Windows-CodeIntegrity/Operational since then.
    - New events and no -AcceptRemaining: prints "NOT ready to enforce" and the Export-CIEventEvidence.ps1 command that
      shows each event in detail, then stops without copying anything.
    - Otherwise copies C:\WDAC\Source\Base-Audit-Merged.xml to C:\WDAC\Source\Base-Enforce.xml (a copy of the screened
      policy), so the only manual step left before enforcing is the App Control Policy Wizard (Step 6).
    - An existing Base-Enforce.xml that is identical is left as it is. A different one is never overwritten silently: an
      interactive session is asked (timestamped copy [default], overwrite, or cancel), a non-interactive session writes
      Base-Enforce_<yyyyMMdd-HHmmss>.xml, and -Overwrite replaces it without asking.

    It never compiles or deploys a policy and never calls CiTool.exe. A missing ScreenStart.txt or Base-Audit-Merged.xml
    stops the script with a "STOP:" error.

.PARAMETER AcceptRemaining
    Prepare Base-Enforce.xml even though new 3076 events remain. Use it only when every remaining event is for an
    application you intend to keep blocked (for example the block-test app or its updater). Default: off.

.PARAMETER Overwrite
    Replace an existing, different C:\WDAC\Source\Base-Enforce.xml without asking. Default: off (ask in an interactive
    session; write a timestamped copy in a non-interactive one).

.EXAMPLE
    .\5_audit_merged_events.ps1
    Counts the new 3076 events since ScreenStart.txt; when there are none, prepares Base-Enforce.xml.

.EXAMPLE
    .\5_audit_merged_events.ps1 -AcceptRemaining
    Prepares Base-Enforce.xml although events remain, because every remaining event is for an app you intend to block.

.EXAMPLE
    .\5_audit_merged_events.ps1 -Overwrite
    Replaces an existing, different Base-Enforce.xml with the screened policy without asking.

.NOTES
    File:      5_audit_merged_events.ps1
    Step:      5 - screen the merged audit policy (after script 4 and a reboot); next: Wizard Step 6, then 6_enforce_policy.ps1
    Authors:   dcodev1702
    Created:   2026-10-22
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 edition (elevated "Windows PowerShell" console or ISE; elevation is not checked by the
               script). No modules. Needs C:\WDAC\Events\ScreenStart.txt and C:\WDAC\Source\Base-Audit-Merged.xml from script 4.
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/scripts/pwsh_5.1)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/README.md
#>
param(
    [switch]$AcceptRemaining,
    [switch]$Overwrite
)

# 1. $ScreenStart is recorded by 4_merge_audit_base_and_events_policies.ps1 in C:\WDAC\Events\ScreenStart.txt so it survives the reboot
#    (a $ScreenStart already set in this session is used as is)
if (-not $ScreenStart) {
    $ScreenStartFile = 'C:\WDAC\Events\ScreenStart.txt'
    if (-not (Test-Path -LiteralPath $ScreenStartFile)) { throw "STOP: `$ScreenStart is not set and $ScreenStartFile was not found. Run 4_merge_audit_base_and_events_policies.ps1 first (it records the start of the screening window)." }
    # Script 4 writes the time in round-trip ('o') format, which [datetime]::Parse reads in any culture
    $ScreenStart = [datetime]::Parse((Get-Content -LiteralPath $ScreenStartFile -Raw).Trim())
}

# 2. Check for any NEW 3076 events generated after $ScreenStart
#    (Get-WinEvent reports "no events found" as an error, so SilentlyContinue turns that case into a count of 0)
$Remaining3076 = @(Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-CodeIntegrity/Operational'
    Id        = 3076
    StartTime = $ScreenStart
} -ErrorAction SilentlyContinue)

Write-Host "New 3076 events since screening started: $($Remaining3076.Count)" -ForegroundColor Cyan
$Remaining3076 | Select-Object TimeCreated, Message | Format-List

# 3. Screening is clean (or the remaining events were reviewed with -AcceptRemaining): prepare Base-Enforce.xml for the Wizard (Step 6)
if ($Remaining3076.Count -gt 0 -and -not $AcceptRemaining) {
    Write-Host "NOT ready to enforce: $($Remaining3076.Count) new 3076 event(s). If any are for an application you need, repeat Steps 4 and 5. If every one is for an application you intend to keep blocked, re-run this script with -AcceptRemaining." -ForegroundColor Yellow
    Write-Host "Per-event detail (file, process, signer, hashes): .\Export-CIEventEvidence.ps1 -StartTime '$($ScreenStart.ToString('o'))'" -ForegroundColor Cyan
    return
}

# 4. The screened audit policy (script 4 output) is the source of Base-Enforce.xml
$MergedXml = 'C:\WDAC\Source\Base-Audit-Merged.xml'
$EnforceXml = 'C:\WDAC\Source\Base-Enforce.xml'
if (-not (Test-Path -LiteralPath $MergedXml)) { throw "STOP: $MergedXml not found. Run 4_merge_audit_base_and_events_policies.ps1 first." }

# The copy gets this timestamp (below), so a Base-Enforce.xml newer than its source was edited after it was prepared
$MergedTime = (Get-Item -LiteralPath $MergedXml).LastWriteTime
$Target = $EnforceXml
if (Test-Path -LiteralPath $EnforceXml) {
    # Same content (SHA-256): already prepared, nothing to do
    if ((Get-FileHash -LiteralPath $EnforceXml).Hash -eq (Get-FileHash -LiteralPath $MergedXml).Hash) {
        Write-Host 'Base-Enforce.xml is already prepared (identical to Base-Audit-Merged.xml). Next: open it in the App Control Policy Wizard and turn Audit Mode OFF (Step 6).' -ForegroundColor Green
        return
    }

    # Base-Enforce.xml exists and differs: never overwrite silently. Ask; unless told otherwise, write a timestamped copy next to it.
    $Why = if ((Get-Item -LiteralPath $EnforceXml).LastWriteTime -gt $MergedTime) { 'was changed after it was prepared (for example in the Wizard)' } else { 'was prepared from an older merge' }
    $Stamped = Join-Path (Split-Path -Parent $EnforceXml) "Base-Enforce_$(Get-Date -Format 'yyyyMMdd-HHmmss').xml"
    # $Choice: 0 = timestamped copy (default), 1 = overwrite, 2 = cancel. Prompt only when a person can answer: interactive,
    # not started with -NonInteractive, and console input not redirected (the ISE is allowed explicitly). A host that cannot
    # show the prompt, or a non-interactive session, gets the timestamped copy.
    if ($Overwrite) { $Choice = 1 }
    elseif ([Environment]::UserInteractive -and -not ([Environment]::GetCommandLineArgs() -match '^[-/]noni') -and ($Host.Name -match 'ISE' -or -not [Console]::IsInputRedirected)) {
        $Options = @(
            (New-Object System.Management.Automation.Host.ChoiceDescription '&Timestamped copy', "Keep Base-Enforce.xml and write $(Split-Path -Leaf $Stamped)"),
            (New-Object System.Management.Automation.Host.ChoiceDescription '&Overwrite', 'Replace Base-Enforce.xml with the screened policy'),
            (New-Object System.Management.Automation.Host.ChoiceDescription '&Cancel', 'Change nothing')
        )
        try { $Choice = $Host.UI.PromptForChoice('Base-Enforce.xml already exists', "Base-Enforce.xml $Why. How should the screened policy be saved?", $Options, 0) }
        catch { $Choice = 0 }
    }
    else { $Choice = 0 }
    if ($Choice -eq 2) { Write-Host 'Cancelled - nothing was changed.' -ForegroundColor Yellow; return }
    if ($Choice -eq 0) { $Target = $Stamped; Write-Warning "Base-Enforce.xml $Why and was left untouched. The screened policy was written to $Target instead (use -Overwrite to replace Base-Enforce.xml)." }
}
# 5. Write the screened policy to the chosen target (6_enforce_policy.ps1 later uses the newest Base-Enforce*.xml)
Copy-Item -LiteralPath $MergedXml -Destination $Target -Force -ErrorAction Stop
# Keeping the copy's timestamp equal to its source lets a later save (the Wizard) be recognised as an edit
(Get-Item -LiteralPath $Target).LastWriteTime = $MergedTime
Write-Host "$(Split-Path -Leaf $Target) prepared from Base-Audit-Merged.xml. Next: open it in the App Control Policy Wizard and turn Audit Mode OFF (Step 6), then run 6_enforce_policy.ps1 (it uses the newest Base-Enforce*.xml)." -ForegroundColor Green
