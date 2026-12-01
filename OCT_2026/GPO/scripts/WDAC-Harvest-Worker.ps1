# Rule worker for 5_1_GPO_harvest_audit_events.ps1. Runs ONLY in Windows PowerShell 5.1 (powershell.exe): ConfigCI rule objects
# do not survive the PowerShell 7 compatibility session (Merge-CIPolicy / New-CIPolicy -Rules reject them). ASCII-only.
# It changes nothing on the device: it reads one JSON request and writes the two XML files and the JSON result it names.
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File WDAC-Harvest-Worker.ps1 -RequestJson <file>
# Request: { Level, Fallback[], BaseXml, EventsXml, MergedXml, ResultJson, Files[ { Key, Path } ] }
#   1. New-CIPolicyRule -DriverFilePath <file> -Level <Level> -Fallback <Fallback> for each file (ConfigCI places each rule in
#      the kernel or user signing scenario itself);
#   2. New-CIPolicy -Rules ... -UserPEs -MultiplePolicyFormat -> EventsXml;
#   3. Merge-CIPolicy -PolicyPaths BaseXml, EventsXml -> MergedXml (the base FIRST: it keeps its GUID, type, name and version).
# Result: { Ok, Error, Files[ { Key, Ok, Rules, Level, Warnings, Error } ], EventsXml, MergedXml }
param([Parameter(Mandatory)][string]$RequestJson)

$ErrorActionPreference = 'Stop'
$Result = [ordered]@{ Ok = $false; Error = ''; PowerShell = "$($PSVersionTable.PSVersion)"; Files = @(); EventsXml = ''; MergedXml = '' }
$ResultFile = ''
$Levels = @('FilePublisher', 'SignedVersion', 'Publisher', 'Hash')
try {
    if ($PSVersionTable.PSEdition -eq 'Core') { throw 'this worker must run in Windows PowerShell 5.1 (powershell.exe), not PowerShell 7' }
    if (-not (Test-Path -LiteralPath $RequestJson -PathType Leaf)) { throw "request file $RequestJson not found" }
    $Req = Get-Content -LiteralPath $RequestJson -Raw | ConvertFrom-Json
    $ResultFile = "$($Req.ResultJson)"
    foreach ($Key in 'BaseXml', 'EventsXml', 'MergedXml', 'ResultJson') { if (-not "$($Req.$Key)") { throw "request has no $Key" } }
    foreach ($Key in 'EventsXml', 'MergedXml', 'ResultJson') { if (-not (Test-Path -LiteralPath (Split-Path -Parent "$($Req.$Key)") -PathType Container)) { throw "folder of $Key ($($Req.$Key)) does not exist" } }
    if (-not (Test-Path -LiteralPath "$($Req.BaseXml)" -PathType Leaf)) { throw "base policy $($Req.BaseXml) not found" }
    if ($Levels -notcontains "$($Req.Level)") { throw "Level '$($Req.Level)' is not one of $($Levels -join ', ')" }
    $Fallback = @(@($Req.Fallback) | Where-Object { $_ } | ForEach-Object { "$_" })
    foreach ($F in $Fallback) { if ($Levels -notcontains $F) { throw "Fallback '$F' is not one of $($Levels -join ', ')" } }
    Import-Module ConfigCI -ErrorAction Stop

    $Rules = New-Object System.Collections.Generic.List[object]
    $Rows = New-Object System.Collections.Generic.List[object]
    foreach ($F in @($Req.Files)) {
        $Row = [ordered]@{ Key = "$($F.Key)"; Ok = $false; Rules = 0; Level = ''; Warnings = ''; Error = '' }
        try {
            $Path = "$($F.Path)"
            # A path from an event is data: only a literal, existing file without wildcard characters is passed on
            if (-not $Path -or $Path -match '[\[\]\*\?]' -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'file not found on this device (or wildcard characters in its path)' }
            $Warn = $null
            $Params = @{ DriverFilePath = $Path; Level = "$($Req.Level)"; WarningVariable = 'Warn'; WarningAction = 'SilentlyContinue'; ErrorAction = 'Stop' }
            if ($Fallback.Count) { $Params.Fallback = $Fallback }
            $Got = New-Object System.Collections.Generic.List[object]
            foreach ($Ret in @(New-CIPolicyRule @Params)) { foreach ($X in $Ret) { if ($X) { $Got.Add($X) } } }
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
finally {
    if ($ResultFile) {
        try { [IO.File]::WriteAllText($ResultFile, ([pscustomobject]$Result | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($true))) } catch { }
    }
}
if ($Result.Ok) { exit 0 } else { exit 1 }
