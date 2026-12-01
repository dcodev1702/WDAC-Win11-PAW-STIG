<#
.SYNOPSIS
    ConfigCI rule worker for 5_1_GPO_harvest_audit_events.ps1: builds allow rules for files on disk and merges them into
    the base policy XML. Runs ONLY in Windows PowerShell 5.1.

.DESCRIPTION
    5_1 (Invoke-WdacRuleWorker in WDAC-Harvest.ps1) starts it as a child process in Windows PowerShell 5.1
    (powershell.exe), also when 5_1 itself runs in PowerShell 7: ConfigCI rule objects do not survive the PowerShell 7
    compatibility session (Merge-CIPolicy / New-CIPolicy -Rules reject them). ASCII-only.

    It changes nothing on the device: it reads one JSON request and writes only the two XML files and the JSON result
    the request names (in the harvest's work folder).

    Request: { Level, Fallback[], BaseXml, EventsXml, MergedXml, ResultJson, Files[ { Key, Path } ] }
      1. New-CIPolicyRule -DriverFilePath <file> -Level <Level> -Fallback <Fallback> for each file (ConfigCI places
         each rule in the kernel or user signing scenario itself). A path comes from an event and is data: only a
         literal, existing file without wildcard characters is used.
      2. New-CIPolicy -Rules ... -UserPEs -MultiplePolicyFormat -> EventsXml;
      3. Merge-CIPolicy -PolicyPaths BaseXml, EventsXml -> MergedXml (the base FIRST: it keeps its GUID, type, name
         and version).
    Steps 2 and 3 run only when at least one rule was made; otherwise EventsXml / MergedXml stay empty in the result.

    Result (UTF-8 with BOM): { Ok, Error, PowerShell, Files[ { Key, Ok, Rules, Level, Warnings, Error } ], EventsXml,
    MergedXml }. A file that yields no rule is reported in its row (Ok = false, Error) and does not stop the others;
    5_1 then builds hash rules from the event for it.

.PARAMETER RequestJson
    Path of the JSON request that 5_1 writes (worker-request.json in <GpoRoot>\Harvest\<stamp>\work). Required.

.EXAMPLE
    powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\WDAC-Harvest-Worker.ps1 -RequestJson C:\WDAC\GPO\Harvest\20261201-101500\work\worker-request.json
    How 5_1 starts it. Run by hand with a saved request, it rebuilds that request's XML files and result.

.EXAMPLE
    powershell.exe -NoProfile -File .\WDAC-Harvest-Worker.ps1 -RequestJson .\worker-request.json; $LASTEXITCODE
    Exit code 0 = Ok, 1 = failed; the reason is in the result file (Error, Files[].Error).

.OUTPUTS
    The files the request names: EventsXml and MergedXml (only when rules were made) and ResultJson.
    Exit 0 = Ok, exit 1 = failed.

.NOTES
    File:      WDAC-Harvest-Worker.ps1
    Step:      helper of 5_1 (ConfigCI rule worker, started as a child process)
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-12-01
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 only (powershell.exe), ConfigCI module (inbox); started from the elevated 5_1 run
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/GPO/scripts)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md
#>
param([Parameter(Mandatory)][string]$RequestJson)

$ErrorActionPreference = 'Stop'
# The result starts as a failure; 'finally' writes it whenever the request named a result file, so 5_1 always learns why
$Result = [ordered]@{ Ok = $false; Error = ''; PowerShell = "$($PSVersionTable.PSVersion)"; Files = @(); EventsXml = ''; MergedXml = '' }
$ResultFile = ''
# The same levels 5_1 accepts (no FileName / FilePath)
$Levels = @('FilePublisher', 'SignedVersion', 'Publisher', 'Hash')
try {
    if ($PSVersionTable.PSEdition -eq 'Core') { throw 'this worker must run in Windows PowerShell 5.1 (powershell.exe), not PowerShell 7' }
    if (-not (Test-Path -LiteralPath $RequestJson -PathType Leaf)) { throw "request file $RequestJson not found" }
    $Req = Get-Content -LiteralPath $RequestJson -Raw | ConvertFrom-Json
    $ResultFile = "$($Req.ResultJson)"
    # Validate the request before ConfigCI runs: every path set, the output folders exist, the base exists, known levels
    foreach ($Key in 'BaseXml', 'EventsXml', 'MergedXml', 'ResultJson') { if (-not "$($Req.$Key)") { throw "request has no $Key" } }
    foreach ($Key in 'EventsXml', 'MergedXml', 'ResultJson') { if (-not (Test-Path -LiteralPath (Split-Path -Parent "$($Req.$Key)") -PathType Container)) { throw "folder of $Key ($($Req.$Key)) does not exist" } }
    if (-not (Test-Path -LiteralPath "$($Req.BaseXml)" -PathType Leaf)) { throw "base policy $($Req.BaseXml) not found" }
    if ($Levels -notcontains "$($Req.Level)") { throw "Level '$($Req.Level)' is not one of $($Levels -join ', ')" }
    # A missing, single or array Fallback from JSON becomes a clean string array
    $Fallback = @(@($Req.Fallback) | Where-Object { $_ } | ForEach-Object { "$_" })
    foreach ($F in $Fallback) { if ($Levels -notcontains $F) { throw "Fallback '$F' is not one of $($Levels -join ', ')" } }
    Import-Module ConfigCI -ErrorAction Stop

    # One result row per file; a file that fails is reported in its row and does not stop the others
    $Rules = New-Object System.Collections.Generic.List[object]
    $Rows = New-Object System.Collections.Generic.List[object]
    foreach ($F in @($Req.Files)) {
        $Row = [ordered]@{ Key = "$($F.Key)"; Ok = $false; Rules = 0; Level = ''; Warnings = ''; Error = '' }
        try {
            $Path = "$($F.Path)"
            # A path from an event is data: only a literal, existing file without wildcard characters is passed on
            if (-not $Path -or $Path -match '[\[\]\*\?]' -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'file not found on this device (or wildcard characters in its path)' }
            # ConfigCI warnings are captured for the file's row instead of printed
            $Warn = $null
            $Params = @{ DriverFilePath = $Path; Level = "$($Req.Level)"; WarningVariable = 'Warn'; WarningAction = 'SilentlyContinue'; ErrorAction = 'Stop' }
            if ($Fallback.Count) { $Params.Fallback = $Fallback }
            # New-CIPolicyRule can return nested arrays: flatten them and drop empty entries
            $Got = New-Object System.Collections.Generic.List[object]
            foreach ($Ret in @(New-CIPolicyRule @Params)) { foreach ($X in $Ret) { if ($X) { $Got.Add($X) } } }
            # The level ConfigCI really produced: a FileAttrib = FilePublisher, a signer = the requested signer level, else Hash
            $Kinds = @($Got.ToArray() | ForEach-Object {
                if ("$($_.TypeId)" -eq 'FileAttrib') { 'FilePublisher' }
                elseif ($_.Root) { 'Signer' }
                else { 'Hash' }
            } | Sort-Object -Unique)
            $Row.Level = if ($Kinds -contains 'FilePublisher') { 'FilePublisher' } elseif ($Kinds -contains 'Signer') { "$($Req.Level)" } elseif ($Kinds -contains 'Hash') { 'Hash' } else { '' }
            $Row.Rules = $Got.Count
            $Row.Warnings = (@($Warn) | Where-Object { $_ } | ForEach-Object { "$_" }) -join ' / '
            $Row.Ok = ($Got.Count -gt 0)
            if (-not $Row.Ok) { $Row.Error = 'ConfigCI created no rule at the requested level or fallback' }
            foreach ($X in $Got) { $Rules.Add($X) }
        }
        catch { $Row.Error = $_.Exception.Message }
        $Rows.Add([pscustomobject]$Row)
    }
    $Result.Files = $Rows.ToArray()

    # Only when rules were made: one policy of the new rules, then merged into the base with the base FIRST (it keeps its
    # identity); each output file is checked to exist
    if ($Rules.Count) {
        New-CIPolicy -FilePath "$($Req.EventsXml)" -Rules ([object[]]$Rules.ToArray()) -UserPEs -MultiplePolicyFormat -WarningAction SilentlyContinue | Out-Null
        if (-not (Test-Path -LiteralPath "$($Req.EventsXml)")) { throw "New-CIPolicy did not write $($Req.EventsXml)" }
        Merge-CIPolicy -PolicyPaths "$($Req.BaseXml)", "$($Req.EventsXml)" -OutputFilePath "$($Req.MergedXml)" -WarningAction SilentlyContinue | Out-Null
        if (-not (Test-Path -LiteralPath "$($Req.MergedXml)")) { throw "Merge-CIPolicy did not write $($Req.MergedXml)" }
        $Result.EventsXml = "$($Req.EventsXml)"; $Result.MergedXml = "$($Req.MergedXml)"
    }
    $Result.Ok = $true
}
catch { $Result.Error = $_.Exception.Message }
# UTF-8 WITH a BOM: the caller reads it back with Get-Content, which in Windows PowerShell 5.1 needs the BOM for non-ASCII paths
finally {
    if ($ResultFile) {
        try { [IO.File]::WriteAllText($ResultFile, ([pscustomobject]$Result | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($true))) } catch { }
    }
}
# The exit code mirrors Ok; 5_1 checks both ($LASTEXITCODE and the result file)
if ($Result.Ok) { exit 0 } else { exit 1 }
