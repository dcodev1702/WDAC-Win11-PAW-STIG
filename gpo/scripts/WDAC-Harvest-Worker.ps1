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

    Request: { Level, Fallback[], BaseXml, EventsXml, MergedXml, ResultJson, Files[ { Key, Path, Kernel, ExpectedFlatHash } ] }
      1. Each user-mode file is copied to <work>\stage\<n>\ and the stage folder is scanned ONCE with Get-SystemDriver, so
         ConfigCI parses the CatRoot catalogs once instead of once per file (about 30 s each time on a PAW). Then
         New-CIPolicyRule -DriverFiles <that file> -Level <Level> -Fallback <Fallback> per file. A driver (Kernel = true,
         or a .sys file) gets its own New-CIPolicyRule -DriverFilePath call instead: the staged scan treats a copied
         driver as a user-mode file and would drop its kernel-scenario rule. A path comes from an event and is data: only
         a literal, existing file without wildcard characters is used. The copies are deleted at the end.
      2. New-CIPolicy -Rules ... -UserPEs -MultiplePolicyFormat -> EventsXml, with the friendly names pointed back from
         the staged copies to the original paths;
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
    Updated:   2026-12-02 (one catalog scan for all files instead of one per file: minutes, not about 30 s per file)
    Requires:  Windows PowerShell 5.1 only (powershell.exe), ConfigCI module (inbox); started from the elevated 5_1 run
    Repo:      https://github.com/dcodev1702/WDAC-Win11-PAW-STIG (gpo/scripts)

.LINK
    https://github.com/dcodev1702/WDAC-Win11-PAW-STIG/blob/main/gpo/README.md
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
    # Turns one New-CIPolicyRule call into the file's row: rules, the level ConfigCI really produced, warnings
    function Add-WorkerRules($Row, [hashtable]$Params) {
        # ConfigCI warnings are captured for the file's row instead of printed
        $Warn = $null
        $Params.Level = "$($Req.Level)"; $Params.WarningVariable = 'Warn'; $Params.WarningAction = 'SilentlyContinue'; $Params.ErrorAction = 'Stop'
        if ($Fallback.Count) { $Params.Fallback = $Fallback }
        # New-CIPolicyRule can return nested arrays: flatten them and drop empty entries
        $Got = New-Object System.Collections.Generic.List[object]
        foreach ($Ret in @(New-CIPolicyRule @Params 6>$null)) { foreach ($X in $Ret) { if ($X) { $Got.Add($X) } } }
        # The level ConfigCI really produced: a FileAttrib = FilePublisher, a signer = the requested signer level, else Hash
        $Kinds = @($Got.ToArray() | ForEach-Object {
            if ("$($_.TypeId)" -eq 'FileAttrib') { 'FilePublisher' }
            elseif ($_.Root) { 'Signer' }
            else { 'Hash' }
        } | Sort-Object -Unique)
        $Row.Level = if ($Kinds -contains 'FilePublisher') { 'FilePublisher' } elseif ($Kinds -contains 'Signer' -and $Req.Level -eq 'FilePublisher' -and $Fallback -contains 'Publisher') { 'Publisher' } elseif ($Kinds -contains 'Signer') { "$($Req.Level)" } elseif ($Kinds -contains 'Hash') { 'Hash' } else { '' }
        $Row.Rules = $Got.Count
        $Row.Warnings = (@($Warn) | Where-Object { $_ } | ForEach-Object { "$_" }) -join ' / '
        $Row.Ok = ($Got.Count -gt 0)
        if (-not $Row.Ok) { $Row.Error = 'ConfigCI created no rule at the requested level or fallback' }
        foreach ($X in $Got) { $Rules.Add($X) }
    }

    # Stage a COPY of every usable file in its own numbered folder (<work>\stage\<n>\<name>) and scan the folder ONCE with
    # Get-SystemDriver: ConfigCI parses the catalogs in CatRoot (thousands of files, about 30 s) once per call, so one
    # New-CIPolicyRule -DriverFilePath per file paid that on every file (74 files = about 40 minutes). FilePublisher, signer
    # and hash rules do not contain the path, so a copy gives the same rules; only the friendly names carry the staged
    # path, and they get the original path back below.
    $Stage = Join-Path (Split-Path -Parent "$($Req.EventsXml)") 'stage'
    $Staged = New-Object System.Collections.Generic.List[object]
    $n = 0
    foreach ($F in @($Req.Files)) {
        $Row = [ordered]@{ Key = "$($F.Key)"; Ok = $false; Rules = 0; Level = ''; Warnings = ''; Error = '' }
        $Rows.Add($Row)
        try {
            $Path = "$($F.Path)"
            # A path from an event is data: only a literal, existing file without wildcard characters is passed on
            if (-not $Path -or $Path -match '[\[\]\*\?]' -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'file not found on this device (or wildcard characters in its path)' }
            # A driver (seen in the kernel scenario, or a .sys) keeps the per-file call: the staged scan classifies a copied
            # driver as a user-mode file and would drop its kernel-scenario (131) rule. Drivers are rare in a harvest.
            if ([bool]$F.Kernel -or $Path -match '(?i)\.sys$') {
                if ($F.ExpectedFlatHash) {
                    # Keep the original open without write or delete sharing while ConfigCI scans it for kernel rules.
                    $Stream = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
                    try {
                        if ((Get-FileHash -InputStream $Stream -Algorithm SHA256).Hash -ne $F.ExpectedFlatHash) { throw 'driver changed since the audit event' }
                        Add-WorkerRules $Row @{ DriverFilePath = $Path }
                    }
                    finally { $Stream.Dispose() }
                }
                else { Add-WorkerRules $Row @{ DriverFilePath = $Path } }
                continue
            }
            $Dir = Join-Path $Stage ($n++)
            New-Item -ItemType Directory -Path $Dir -Force | Out-Null
            $Copy = Join-Path $Dir (Split-Path -Leaf $Path)
            Copy-Item -LiteralPath $Path -Destination $Copy -ErrorAction Stop
            if ($F.ExpectedFlatHash -and (Get-FileHash -LiteralPath $Copy -Algorithm SHA256).Hash -ne $F.ExpectedFlatHash) { throw 'file changed since the audit event' }
            $Staged.Add([pscustomobject]@{ Row = $Row; Copy = $Copy; StageDir = "$Dir\"; OrigDir = "$(Split-Path -Parent $Path)\" })
        }
        catch { $Row.Error = $_.Exception.Message }
    }
    if ($Staged.Count) {
        # One scan for every staged file (-NoShadowCopy: no volume snapshot; -NoScript: PE images only). DriverFile paths come
        # back as \\?\C:\...; a file the scan returns nothing for is reported in its row (5_1 then uses the event's hashes).
        $Drivers = @(Get-SystemDriver -ScanPath $Stage -UserPEs -NoScript -NoShadowCopy -WarningAction SilentlyContinue 6>$null | ForEach-Object { $_ } | Where-Object { $_ })
        $ByPath = @{}
        foreach ($D in $Drivers) { $ByPath["$($D.FilePath)".Replace('\\?\', '').ToLowerInvariant()] = $D }
        foreach ($S in $Staged) {
            try {
                $D = $ByPath[$S.Copy.ToLowerInvariant()]
                if (-not $D) { throw 'ConfigCI found no PE image in this file' }
                Add-WorkerRules $S.Row @{ DriverFiles = @($D) }
            }
            catch { $S.Row.Error = $_.Exception.Message }
        }
    }
    $Result.Files = @($Rows.ToArray() | ForEach-Object { [pscustomobject]$_ })

    # Only when rules were made: one policy of the new rules, then merged into the base with the base FIRST (it keeps its
    # identity); each output file is checked to exist
    if ($Rules.Count) {
        New-CIPolicy -FilePath "$($Req.EventsXml)" -Rules ([object[]]$Rules.ToArray()) -UserPEs -MultiplePolicyFormat -WarningAction SilentlyContinue | Out-Null
        if (-not (Test-Path -LiteralPath "$($Req.EventsXml)")) { throw "New-CIPolicy did not write $($Req.EventsXml)" }
        # Friendly names name the staged copy: put the original folder back (with and without the \\?\ prefix); '$' is
        # doubled because it is special in a regex replacement
        $Doc = New-Object System.Xml.XmlDocument; $Doc.PreserveWhitespace = $true; $Doc.Load("$($Req.EventsXml)")
        foreach ($Node in @($Doc.SelectNodes('//*[@FriendlyName]'))) {
            $Name = $Node.GetAttribute('FriendlyName')
            foreach ($S in $Staged) {
                foreach ($Old in @("\\?\$($S.StageDir)", $S.StageDir)) { $Name = [regex]::Replace($Name, [regex]::Escape($Old), $S.OrigDir.Replace('$', '$$'), 'IgnoreCase') }
            }
            $Node.SetAttribute('FriendlyName', $Name)
        }
        $Doc.Save("$($Req.EventsXml)")
        Merge-CIPolicy -PolicyPaths "$($Req.BaseXml)", "$($Req.EventsXml)" -OutputFilePath "$($Req.MergedXml)" -WarningAction SilentlyContinue | Out-Null
        if (-not (Test-Path -LiteralPath "$($Req.MergedXml)")) { throw "Merge-CIPolicy did not write $($Req.MergedXml)" }
        $Result.EventsXml = "$($Req.EventsXml)"; $Result.MergedXml = "$($Req.MergedXml)"
    }
    $Result.Ok = $true
}
catch { $Result.Error = $_.Exception.Message }
# UTF-8 WITH a BOM: the caller reads it back with Get-Content, which in Windows PowerShell 5.1 needs the BOM for non-ASCII paths.
# The staged copies are removed in any case (they are only needed for the one scan).
finally {
    if ($Stage -and (Test-Path -LiteralPath $Stage)) { Remove-Item -LiteralPath $Stage -Recurse -Force -ErrorAction SilentlyContinue }
    if ($ResultFile) {
        try { [IO.File]::WriteAllText($ResultFile, ([pscustomobject]$Result | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($true))) } catch { }
    }
}
# The exit code mirrors Ok; 5_1 checks both ($LASTEXITCODE and the result file)
if ($Result.Ok) { exit 0 } else { exit 1 }
