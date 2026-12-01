<#
.SYNOPSIS
    Audit-trail helper: writes EVERY CodeIntegrity audit (3076) or enforced-block (3077) event, joined to its 3089
    signature record(s), to a CSV and a Markdown table.

.DESCRIPTION
    Evidence tool for the single-device App Control for Business (WDAC) flow (Steps 4.1, 5 and 8.3). For each Event 3076
    or 3077 it records: time, record ID, location group, file and process (as drive-letter paths), signer / issuer and
    certificate expiry from the matching 3089 events, requested and validated signing levels (number and name), status,
    signing scenario (kernel / user mode), original file name, product name, file version, SHA-256 / SHA-1 hashes,
    whether the file is user-writable, and the policy name, ID, GUID and hash.

    Source of the events:
    - -EvtxPath: every matching event in an exported .evtx file (for example the one the Wizard parses).
    - otherwise the live Microsoft-Windows-CodeIntegrity/Operational log since -StartTime, or, when -StartTime is not
      given, since the time in C:\WDAC\Events\AuditRoundStart.txt (written by 1_compile_and_deploy.ps1).
    A 3089 event belongs to a 3076 / 3077 event when both carry the same ActivityId. A 3089 publisher of 'Unknown' means
    the file is unsigned; the Markdown table then shows "unsigned".

    Writes the CSV (all columns) and a Markdown table (a subset of the columns), creates C:\WDAC\Logs if needed, and
    prints a summary: counts, time range, unsigned count, status counts, and the events grouped by location and signer.
    It reads event logs only and changes nothing else on the device. Stops with "STOP:" when there is no start time.

.PARAMETER EvtxPath
    Path of an exported .evtx file to read instead of the live log, for example C:\WDAC\Events\PAW-Audit-3076.evtx (made
    by 3_capture_ciaudit_events.ps1). When it is set, -StartTime is ignored. Default: none (live log).

.PARAMETER StartTime
    Start of the window in the live CodeIntegrity log. Default: the time in C:\WDAC\Events\AuditRoundStart.txt; if that
    file is missing and neither -EvtxPath nor -StartTime is given, the script stops.

.PARAMETER EventId
    3076 (audit: would have been blocked) or 3077 (enforced: blocked). The 3089 signature events are always read with it.
    Default: 3076.

.PARAMETER OutCsv
    Path of the CSV file. Default: C:\WDAC\Logs\CI-Evidence-<EventId>-<yyyyMMdd-HHmmss>.csv.

.PARAMETER OutMd
    Path of the Markdown file. Default: the -OutCsv path with the extension .md.

.EXAMPLE
    .\Export-CIEventEvidence.ps1 -EvtxPath 'C:\WDAC\Events\PAW-Audit-3076.evtx'
    Exactly what the Wizard parses (Step 4.1).

.EXAMPLE
    .\Export-CIEventEvidence.ps1
    Live log since AuditRoundStart.txt.

.EXAMPLE
    .\Export-CIEventEvidence.ps1 -StartTime (Get-Content C:\WDAC\Events\ScreenStart.txt)
    Screening window (Step 5).

.EXAMPLE
    .\Export-CIEventEvidence.ps1 -EventId 3077 -StartTime (Get-Date).AddMinutes(-30)
    Enforced blocks of the last 30 minutes (Step 8).

.OUTPUTS
    None. Writes the CSV and Markdown files and prints their paths.

.NOTES
    File:      Export-CIEventEvidence.ps1
    Step:      evidence helper for Steps 4.1, 5 and 8.3; also called by New-WDACRunReport.ps1
    Authors:   dcodev1702
    Created:   2026-10-23
    Updated:   2026-12-01
    Requires:  PowerShell 7 or Windows PowerShell 5.1 (identical copy in both folders); run elevated (not checked by the
               script). No ConfigCI or other modules.
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/scripts and OCT_2026/scripts/pwsh_5.1)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/README.md
#>
param(
    [string]$EvtxPath,
    [datetime]$StartTime,
    [ValidateSet(3076, 3077)][int]$EventId = 3076,
    [string]$OutCsv,
    [string]$OutMd
)

$ErrorActionPreference = 'Stop'
# No -EvtxPath and no -StartTime: use the audit window start that 1_compile_and_deploy.ps1 recorded (round-trip format)
if (-not $EvtxPath -and -not $PSBoundParameters.ContainsKey('StartTime')) {
    $AuditStartFile = 'C:\WDAC\Events\AuditRoundStart.txt'
    if (-not (Test-Path -LiteralPath $AuditStartFile)) { throw "STOP: pass -EvtxPath or -StartTime ($AuditStartFile was not found)." }
    $StartTime = [datetime]::Parse((Get-Content -LiteralPath $AuditStartFile -Raw).Trim())
}
# Default output: C:\WDAC\Logs\CI-Evidence-<id>-<timestamp>.csv and a .md with the same name
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
New-Item -Path 'C:\WDAC\Logs' -ItemType Directory -Force | Out-Null
if (-not $OutCsv) { $OutCsv = "C:\WDAC\Logs\CI-Evidence-$EventId-$Stamp.csv" }
if (-not $OutMd) { $OutMd = [IO.Path]::ChangeExtension($OutCsv, '.md') }

# Read the requested event ID and 3089 (signature details) in one pass, from the .evtx file or the live log window.
# SilentlyContinue: Get-WinEvent reports "no events found" as an error, which here just means 0 rows. RecordId = log order.
$Filter = @{ Id = @($EventId, 3089) }
if ($EvtxPath) { $Filter.Path = $EvtxPath } else { $Filter.LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; $Filter.StartTime = $StartTime }
$All = @(Get-WinEvent -FilterHashtable $Filter -ErrorAction SilentlyContinue | Sort-Object RecordId)

# Signing level names (Microsoft Learn: "Understanding App Control event tags")
$SigningLevel = @{ 0 = 'Not checked'; 1 = 'Unsigned'; 2 = 'Enterprise'; 3 = 'Custom 1'; 4 = 'Authenticode'; 5 = 'Custom 2'; 6 = 'Store'; 7 = 'Antimalware'; 8 = 'Microsoft'; 9 = 'Custom 4'; 10 = 'Custom 5'; 11 = 'Dynamic Code Generation'; 12 = 'Windows'; 13 = 'Windows PPL'; 14 = 'Windows TCB'; 15 = 'Custom 6' }

# Map \Device\HarddiskVolumeN\... to drive letters
# (the events log NT device paths; QueryDosDevice returns the device behind each drive letter)
Add-Type -Namespace WdacEvidence -Name Dos -MemberDefinition '[DllImport("kernel32.dll", CharSet=CharSet.Unicode)] public static extern uint QueryDosDevice(string lpDeviceName, System.Text.StringBuilder lpTargetPath, int ucchMax);' -ErrorAction SilentlyContinue
$DeviceMap = @{}
foreach ($Drive in (Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Z]:\\$' })) {
    $Sb = New-Object System.Text.StringBuilder 512
    if ([WdacEvidence.Dos]::QueryDosDevice($Drive.Name + ':', $Sb, 512)) { $DeviceMap[$Sb.ToString()] = $Drive.Name + ':' }
}
function ConvertTo-DosPath([string]$Path) {
    foreach ($Device in $DeviceMap.Keys) { if ($Path.StartsWith($Device + '\', [StringComparison]::OrdinalIgnoreCase)) { return $DeviceMap[$Device] + $Path.Substring($Device.Length) } }
    return $Path
}
# EventData fields of one event as a hashtable: <Data Name="File Name">...</Data> -> $Map['File Name']
function Get-Data($Record) {
    $Map = @{}
    foreach ($D in ([xml]$Record.ToXml()).Event.EventData.Data) { $Map[$D.Name] = "$($D.'#text')" }
    return $Map
}
# Groups a file by where it is installed - no application names are hard-coded
function Get-Location([string]$File) {
    switch -Regex ($File) {
        '^[A-Z]:\\Program Files( \(x86\))?\\([^\\]+)'                      { return $Matches[2] }
        '^[A-Z]:\\Users\\[^\\]+\\\.vscode\\extensions\\([^\\]+?)-\d'       { return "VS Code extension: $($Matches[1])" }
        '^[A-Z]:\\Users\\[^\\]+\\AppData\\Local\\Programs\\([^\\]+)'       { return $Matches[1] }
        '^[A-Z]:\\Users\\'                                                 { return 'User profile' }
        '^[A-Z]:\\ProgramData\\([^\\]+)'                                   { return "ProgramData\$($Matches[1])" }
        '^[A-Z]:\\Windows\\'                                               { return 'Windows' }
        default                                                            { return (Split-Path -Parent $File) }
    }
}

# Index the 3089 signature records by ActivityId: a 3076/3077 event and its 3089 record(s) share the same ActivityId,
# and a file can have several signatures
$Signatures = @{}
foreach ($E in ($All | Where-Object Id -eq 3089)) {
    $Key = "$($E.ActivityId)"
    if (-not $Signatures.ContainsKey($Key)) { $Signatures[$Key] = New-Object System.Collections.Generic.List[object] }
    $Signatures[$Key].Add((Get-Data $E))
}

# One evidence row per 3076/3077 event, joined to its 3089 signer data
$Rows = @(foreach ($E in ($All | Where-Object Id -eq $EventId)) {
    $D = Get-Data $E
    $Sig = @($Signatures["$($E.ActivityId)"] | Where-Object { $_ })
    $File = ConvertTo-DosPath $D['File Name']
    $Requested = [int]$D['Requested Signing Level']
    $Validated = [int]$D['Validated Signing Level']
    [pscustomobject]@{
        TimeCreated           = $E.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss.fff')
        EventId               = $E.Id
        RecordId              = $E.RecordId
        Location              = Get-Location $File
        File                  = $File
        Process               = ConvertTo-DosPath $D['Process Name']
        # 3089 reports an unsigned file as PublisherName/IssuerName 'Unknown'
        Publisher             = (@($Sig | ForEach-Object { $_['PublisherName'] } | Where-Object { $_ -and $_ -ne 'Unknown' } | Select-Object -Unique) -join ' | ')
        Issuer                = (@($Sig | ForEach-Object { $_['IssuerName'] } | Where-Object { $_ -and $_ -ne 'Unknown' } | Select-Object -Unique) -join ' | ')
        CertNotValidAfter     = (@($Sig | ForEach-Object { $_['NotValidAfter'] } | Where-Object { $_ } | Select-Object -Unique) -join ' | ')
        SignatureCount        = $Sig.Count
        # Signing levels and scenario as number + name (SI Signing Scenario: 0 = kernel mode, 1 = user mode)
        RequestedSigningLevel = "$Requested ($($SigningLevel[$Requested]))"
        ValidatedSigningLevel = "$Validated ($($SigningLevel[$Validated]))"
        Status                = $D['Status']
        SigningScenario       = $(if ($D['SI Signing Scenario'] -eq '1') { 'User mode' } elseif ($D['SI Signing Scenario'] -eq '0') { 'Kernel mode' } else { $D['SI Signing Scenario'] })
        OriginalFileName      = $D['OriginalFileName']
        ProductName           = $D['ProductName']
        FileVersion           = $D['FileVersion']
        SHA256Authenticode    = $D['SHA256 Hash']
        SHA256Flat            = $D['SHA256 Flat Hash']
        SHA1Authenticode      = $D['SHA1 Hash']
        UserWriteable         = $D['UserWriteable']
        PolicyName            = $D['PolicyName']
        PolicyId              = $D['PolicyID']
        PolicyGUID            = $D['PolicyGUID']
        PolicyHash            = $D['PolicyHash']
        ActivityId            = "$($E.ActivityId)"
    }
})
$Rows | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8

# Markdown table for the audit trail: a subset of the CSV columns, paths and hashes in code spans
$Md = New-Object System.Text.StringBuilder
[void]$Md.AppendLine("| # | Time | Record | Location | File | Process | Signer (3089) | Validated level | SHA-256 (Authenticode) |")
[void]$Md.AppendLine("|---:|---|---:|---|---|---|---|---|---|")
$i = 0
foreach ($R in $Rows) {
    $i++
    $Signer = if ($R.Publisher) { "$($R.Publisher) - *$($R.Issuer)*" } else { '*unsigned*' }
    [void]$Md.AppendLine("| $i | $($R.TimeCreated) | $($R.RecordId) | $($R.Location) | ``$($R.File)`` | ``$(Split-Path -Leaf $R.Process)`` | $Signer | $($R.ValidatedSigningLevel) | ``$($R.SHA256Authenticode)`` |")
}
Set-Content -LiteralPath $OutMd -Value $Md.ToString() -Encoding UTF8

# Console summary: counts, time range, unsigned count, status counts, and the events grouped by location and signer
$Source = if ($EvtxPath) { $EvtxPath } else { "live log since $($StartTime.ToString('o'))" }
Write-Host "$($Rows.Count) x $EventId event(s), $(@($All | Where-Object Id -eq 3089).Count) x 3089 from $Source" -ForegroundColor Cyan
if ($Rows.Count -gt 0) {
    Write-Host "Time range: $($Rows[0].TimeCreated) -> $($Rows[-1].TimeCreated) | unsigned: $(@($Rows | Where-Object { -not $_.Publisher }).Count) | status: $((@($Rows | Group-Object Status | ForEach-Object { "$($_.Name) x$($_.Count)" })) -join ', ')"
    $Rows | Group-Object Location, { if ($_.Publisher) { $_.Publisher } else { '(unsigned)' } } | Sort-Object Count -Descending | Select-Object Count, Name | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
}
Write-Host "CSV: $OutCsv"
Write-Host "Markdown: $OutMd"
