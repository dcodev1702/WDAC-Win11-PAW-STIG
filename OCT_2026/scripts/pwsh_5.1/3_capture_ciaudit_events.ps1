<#
.SYNOPSIS
    Previews and exports the CodeIntegrity Event 3076 (audit) and 3089 (signature details) entries logged since the audit
    window started, as the input for the App Control Policy Wizard.

.DESCRIPTION
    Step 4.1 of the single-device flow: run after the reboot and application run of Step 3, before the Wizard converts
    the events into Events-Allow.xml (Step 4.2).

    Windows PowerShell 5.1 edition: run it in an elevated "Windows PowerShell" console or ISE. The code has no
    edition-specific parts and is the same as the PowerShell 7 copy in OCT_2026/scripts.

    In order, it:
      1. Reads the audit window start from C:\WDAC\Events\AuditRoundStart.txt (written by 1_compile_and_deploy.ps1) and
         stops if the file is missing.
      2. Lists the unique files behind every Event 3076 since then, with their event count, and stops if there are none.
      3. Exports ONLY events 3076 and 3089 from that window to C:\WDAC\Events\PAW-Audit-3076.evtx with wevtutil.exe,
         overwriting an earlier export.
      4. Reads the export back, compares its 3076 count with the live log (a warning if they differ) and prints the 3089
         count.
      5. Prints the Export-CIEventEvidence.ps1 command that writes the evidence CSV / Markdown for the export.

    It writes only the .evtx file. No parameters and no Y/N prompt. A failed check stops the script with a terminating
    'STOP:' error.

.EXAMPLE
    .\3_capture_ciaudit_events.ps1
    Previews the audited files and writes C:\WDAC\Events\PAW-Audit-3076.evtx for the Wizard (Step 4.2).

.OUTPUTS
    Console tables and status lines; the .evtx export in C:\WDAC\Events.

.NOTES
    File:      3_capture_ciaudit_events.ps1
    Step:      4.1 (Phase 3 - Capture What Your Apps Need), after Step 3, before the Wizard (Step 4.2)
    Authors:   dcodev1702
    Created:   2026-10-22
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 (no edition-specific code), elevated session (reading and exporting the
               CodeIntegrity log; the script does not check it), wevtutil.exe
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/scripts/pwsh_5.1)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/README.md
#>

# Start of the audit window (ISO 8601 text written by 1_compile_and_deploy.ps1); only events after it belong to this round
$AuditStartFile = 'C:\WDAC\Events\AuditRoundStart.txt'
if (-not (Test-Path -LiteralPath $AuditStartFile)) { throw "STOP: $AuditStartFile not found. Run 1_compile_and_deploy.ps1 first (it records the start of the audit window)." }
$AuditRoundStart = [datetime]::Parse((Get-Content -LiteralPath $AuditStartFile -Raw).Trim())

# 1. Preview unique files that generated Event ID 3076 during our test window
$Events3076 = @(Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-CodeIntegrity/Operational'
    Id        = 3076
    StartTime = $AuditRoundStart
} -ErrorAction SilentlyContinue)

if ($Events3076.Count -eq 0) { throw "STOP: No Event ID 3076 found since $AuditRoundStart. Confirm the audit policy is active (script 2), you are elevated, and you ran your applications after the audit window started." }

# One row per file, most frequent first. The path is read from whichever of these EventData fields the event carries.
$Events3076 | ForEach-Object {
    $Xml = [xml]$_.ToXml()
    $File = ($Xml.Event.EventData.Data | Where-Object Name -in 'FileNameBuffer', 'FileName', 'File Name').'#text'
    [pscustomobject]@{
        TimeCreated = $_.TimeCreated
        FilePath    = $File
    }
} | Group-Object FilePath | Select-Object Count, Name | Sort-Object Count -Descending | Format-Table -AutoSize

# 2. Export ONLY 3076 + 3089 events since $AuditRoundStart to C:\WDAC\Events\PAW-Audit-3076.evtx
#    The XPath filter compares the event's SystemTime, which is UTC, so the local start time is converted
$StartUtc = $AuditRoundStart.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
$EvtxPath = 'C:\WDAC\Events\PAW-Audit-3076.evtx'

#    epl = export log; /q: keeps only 3076 + 3089 inside the window; /ow:true overwrites an earlier export
& wevtutil.exe epl 'Microsoft-Windows-CodeIntegrity/Operational' $EvtxPath "/q:*[System[(EventID=3076 or EventID=3089) and TimeCreated[@SystemTime>='$StartUtc']]]" /ow:true
if ($LASTEXITCODE -ne 0) { throw "STOP: wevtutil.exe failed to export events (exit code $LASTEXITCODE). Run this from an elevated session." }
Get-Item -LiteralPath $EvtxPath -ErrorAction Stop | Select-Object FullName, Length, LastWriteTime

# 3. Read the export back: it must hold the same 3076 count as the live log, and one or more 3089 per 3076
#    (no 3089 for a 3076 means the Wizard can only offer a Hash rule for that file)
#    The script warns on a 3076 count mismatch; the 3089 count is only printed, not paired with each 3076.
$Exported = @(Get-WinEvent -Path $EvtxPath -ErrorAction SilentlyContinue)
$Exported3076 = @($Exported | Where-Object Id -eq 3076).Count
Write-Host "Exported: $Exported3076 x 3076, $(@($Exported | Where-Object Id -eq 3089).Count) x 3089 (live log: $($Events3076.Count) x 3076 since $($AuditRoundStart.ToString('o')))" -ForegroundColor Cyan
if ($Exported3076 -ne $Events3076.Count) { Write-Warning 'The exported 3076 count differs from the live log. New events may have arrived during the export; re-run this script before Step 4.2.' }
Write-Host "Evidence (every event, with hashes and signer): .\Export-CIEventEvidence.ps1 -EvtxPath '$EvtxPath'" -ForegroundColor Cyan
