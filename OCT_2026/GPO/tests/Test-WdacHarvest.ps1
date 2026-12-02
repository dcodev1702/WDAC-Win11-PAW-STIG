<#
.SYNOPSIS
    Tests the audit-event harvest behind 5_1_GPO_harvest_audit_events.ps1 (WDAC-Harvest.ps1 and
    WDAC-Harvest-Worker.ps1) with recorded 3076 / 3089 events, without changing anything on this computer.

.DESCRIPTION
    Builds recorded Code Integrity audit events (3076 plus their 3089 signature records, in the same EventData XML
    shape Get-WinEvent returns), feeds them into the harvest functions that 5_1 uses, and checks the results
    against the policy kit (Base-Audit.xml, PolicyGuid.txt).

    What it proves:
      1. Paths: \Device\HarddiskVolumeN, \??\, \SystemRoot and System32\ become drive paths; user names in
         C:\Users\<name> become %USERPROFILE% (Public is kept).
      2. Events: 3076 + 3089 records join by ActivityID (one object per 3076); GUIDs normalized; an 'Unknown'
         publisher means unsigned; signing scenarios read.
      3. De-conflict against the kit base: one item per file across events; deny rules found by hash, by file name
         and by denied signer, each only in its own signing scenario; -ExcludedAppPattern; missing files;
         user-profile, temp and unsigned flags; events of another policy left out.
      4. Hash rules from events: one SHA1 and one SHA256 rule per file, in the right scenario (131 kernel /
         12 user), never added twice, schema-valid.
      5. A whole harvest in scratch folders with real files (rules built by the Windows PowerShell 5.1 ConfigCI
         worker) and missing ones (hash rules from the event): RulesBuilt, every base rule and option kept
         (option 18 too), no user name in the policy, harvest record and evidence written. Then a CLEAN screening
         writes Base-Enforce.xml with the same rules and the Audit options minus Audit Mode.
      6. The gate refuses what it must: a policy whose option 18 was flipped, and an Enforce policy with an extra
         rule, both FAIL.
      7. Real 3076 events of this computer parse (read-only; WARN when there are none or the log cannot be read).

    How it stays safe: every file it writes is under -WorkRoot (scratch Source and Harvest folders stand in for
    the real ones), the CodeIntegrity log and the real program files are only read, and no policy is deployed.

    Results: a console table, <WorkRoot>\Test-WdacHarvest.csv and a transcript next to it. -WorkRoot is kept for
    review. Exit code 1 on any FAIL.

.PARAMETER KitPath
    Folder that holds the policy kit: Base-Audit.xml and PolicyGuid.txt. Default: ..\policy next to this tests
    folder (OCT_2026\GPO\policy). The kit is only read; the harvest works on copies.

.PARAMETER ScriptsPath
    Folder that holds WDAC-GPO-Common.ps1, WDAC-Harvest.ps1 and WDAC-Harvest-Worker.ps1. Default: ..\scripts
    (OCT_2026\GPO\scripts).

.PARAMETER WorkRoot
    Work folder for the run: policy copies, the scratch Source and Harvest folders, the results CSV and the
    transcript. Created if missing and kept afterwards. Default: %TEMP%\WDAC-Harvest-Test-<yyyyMMdd-HHmmss>.
    Keep it short: the harvest nests work folders below it, and Windows PowerShell 5.1 can fail on paths past
    260 characters.

.EXAMPLE
    .\tests\Test-WdacHarvest.ps1
    Run from OCT_2026\GPO in an elevated console: kit ..\policy, scripts ..\scripts, results in %TEMP%.

.EXAMPLE
    pwsh -NoProfile -File .\tests\Test-WdacHarvest.ps1 -KitPath D:\kit
    Runs in PowerShell 7 against a kit copied into an enclave (ConfigCI loads through Windows PowerShell compatibility).

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-WdacHarvest.ps1 -WorkRoot C:\T\harvest
    Runs in Windows PowerShell 5.1 with a short work folder.

.OUTPUTS
    None to the pipeline. Writes <WorkRoot>\Test-WdacHarvest.csv (Status OK / INFO / WARN / FAIL, Check, Detail)
    once -WorkRoot exists, and Test-WdacHarvest.log (transcript) next to it.
    Exit code 1 when any check FAILED.

.NOTES
    File:      Test-WdacHarvest.ps1
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-12-01
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated (check 7 reads the CodeIntegrity log; the test does
               not enforce elevation and reports a log it cannot read as WARN); ConfigCI module; powershell.exe
               (the rule worker runs in Windows PowerShell 5.1); Git for Windows or PowerShell 7 installed (real
               third-party files to build rules from); %windir%\schemas\CodeIntegrity\cipolicy.xsd.
    Results:   48 checks, 0 FAIL in Windows PowerShell 5.1 and in PowerShell 7 (2026-12-01).
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/GPO/tests)
    ASCII-only source.

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md
#>

param(
    [string]$KitPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'policy'),
    [string]$ScriptsPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts'),
    [string]$WorkRoot = (Join-Path $env:TEMP ('WDAC-Harvest-Test-' + (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
$ErrorActionPreference = 'Stop'
# Every check adds one row (Status, Check, Detail); Assert-That turns a condition into OK or FAIL
$Results = New-Object System.Collections.Generic.List[object]
function Add-TestResult([string]$Status, [string]$Check, [string]$Detail) { $Results.Add([pscustomobject]@{ Status = $Status; Check = $Check; Detail = $Detail }) }
function Assert-That([bool]$Condition, [string]$Check, [string]$Detail) { Add-TestResult $(if ($Condition) { 'OK' } else { 'FAIL' }) $Check $Detail }

# A recorded event: the same EventData XML shape Get-WinEvent returns, with Id / ActivityId / TimeCreated / RecordId
$EvNs = 'http://schemas.microsoft.com/win/2004/08/events/event'
function New-FakeRecord([int]$Id, [guid]$ActivityId, [datetime]$Time, [long]$RecordId, [System.Collections.IDictionary]$Data) {
    $Sb = New-Object System.Text.StringBuilder
    [void]$Sb.Append("<Event xmlns=`"$EvNs`"><System><EventID>$Id</EventID></System><EventData>")
    foreach ($K in $Data.Keys) { [void]$Sb.Append('<Data Name="' + [Security.SecurityElement]::Escape("$K") + '">' + [Security.SecurityElement]::Escape("$($Data[$K])") + '</Data>') }
    [void]$Sb.Append('</EventData></Event>')
    # ToXml() is what the harvest calls on a real EventLogRecord to read its EventData
    $O = [pscustomobject]@{ Id = $Id; ActivityId = $ActivityId; TimeCreated = $Time; RecordId = $RecordId; Xml = $Sb.ToString() }
    $O | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
    return $O
}
$Script:RecNo = 1000   # RecordId counter: every recorded event gets its own number
# One 3076 (+ one 3089 per publisher) for a file. -Kernel = SI Signing Scenario 0.
# Defaults: random hashes, no publisher (one 3089 'Unknown' = unsigned), and the kit's GUID with the test label as the policy.
function New-AuditEvent {
    param([string]$File, [switch]$Kernel, [string]$Sha1 = '', [string]$Sha256 = '', [string]$Flat256 = '', [string]$Ofn = '', [string]$Version = '',
          [string]$Product = '', [string[]]$Publisher = @(), [datetime]$Time = (Get-Date), [string]$Guid = $Script:TestGuid, [string]$Label = $Script:TestLabel)
    $Act = [guid]::NewGuid()
    if (-not $Sha1) { $Sha1 = -join (1..40 | ForEach-Object { '0123456789ABCDEF'[(Get-Random -Maximum 16)] }) }
    if (-not $Sha256) { $Sha256 = -join (1..64 | ForEach-Object { '0123456789ABCDEF'[(Get-Random -Maximum 16)] }) }
    $Script:RecNo++
    # The 3076 and its 3089 records share one ActivityId, which is how the harvest joins them
    New-FakeRecord 3076 $Act $Time $Script:RecNo ([ordered]@{
        'File Name' = $File; 'Process Name' = '\Device\HarddiskVolume9\Windows\explorer.exe'; 'SI Signing Scenario' = $(if ($Kernel) { '0' } else { '1' })
        'SHA1 Hash' = $Sha1; 'SHA256 Hash' = $Sha256; 'SHA1 Flat Hash' = ''; 'SHA256 Flat Hash' = $Flat256
        'OriginalFileName' = $Ofn; 'InternalName' = $Ofn; 'FileDescription' = ''; 'ProductName' = $Product; 'FileVersion' = $Version
        'UserWriteable' = 'false'; 'PolicyName' = 'PAW-WDAC-GPO-Audit'; 'PolicyID' = $Label; 'PolicyGUID' = "{$Guid}"; 'Status' = '0x0'
    })
    $I = 0
    foreach ($P in @($Publisher)) { $I++; $Script:RecNo++; New-FakeRecord 3089 $Act $Time $Script:RecNo ([ordered]@{ 'Signature' = "$I"; 'TotalSignatureCount' = "$(@($Publisher).Count)"; 'PublisherName' = $P; 'IssuerName' = "$P Code Signing CA"; 'PublisherTBSHash' = ('C' * 64); 'IssuerTBSHash' = ('D' * 64); 'NotValidAfter' = '2030-01-01T00:00:00Z' }) }
    if (-not @($Publisher).Count) { $Script:RecNo++; New-FakeRecord 3089 $Act $Time $Script:RecNo ([ordered]@{ 'Signature' = '0'; 'TotalSignatureCount' = '0'; 'PublisherName' = 'Unknown'; 'IssuerName' = 'Unknown' }) }
}
# Allowed signers + file rule references per signing scenario of a policy XML, keyed by its Value (12 user / 131 kernel)
function Get-ScenarioCounts([string]$XmlPath) {
    $D = New-Object System.Xml.XmlDocument; $D.Load($XmlPath)
    $Out = @{}
    foreach ($Sc in $D.SiPolicy.SigningScenarios.SigningScenario) { $Out["$($Sc.Value)"] = @($Sc.ProductSigners.AllowedSigners.AllowedSigner | Where-Object { $_ }).Count + @($Sc.ProductSigners.FileRulesRef.FileRuleRef | Where-Object { $_ }).Count }
    return $Out
}

$Started = $false   # true once the transcript runs, so finally stops only a transcript this test started
try {
    # ------------------------------------------------------------ preconditions (nothing is created before they pass)
    foreach ($F in 'Base-Audit.xml', 'PolicyGuid.txt') { if (-not (Test-Path -LiteralPath (Join-Path $KitPath $F))) { throw "STOP: kit file $F not found in $KitPath. Nothing was changed." } }
    foreach ($F in 'WDAC-GPO-Common.ps1', 'WDAC-Harvest.ps1', 'WDAC-Harvest-Worker.ps1') { if (-not (Test-Path -LiteralPath (Join-Path $ScriptsPath $F))) { throw "STOP: $F not found in $ScriptsPath. Nothing was changed." } }
    # PowerShell 7 loads ConfigCI through the Windows PowerShell compatibility session
    if ($PSVersionTable.PSEdition -eq 'Core') { Import-Module ConfigCI -UseWindowsPowerShell -WarningAction SilentlyContinue 3>$null } else { Import-Module ConfigCI }
    # The same helpers 5_1 dot-sources, so the test calls the real harvest functions
    . (Join-Path $ScriptsPath 'WDAC-GPO-Common.ps1')
    . (Join-Path $ScriptsPath 'WDAC-Harvest.ps1')
    New-Item -Path $WorkRoot -ItemType Directory -Force | Out-Null
    $WorkRoot = (Resolve-Path -LiteralPath $WorkRoot).ProviderPath
    Start-Transcript -Path (Join-Path $WorkRoot 'Test-WdacHarvest.log') | Out-Null
    $Started = $true
    Add-TestResult 'OK' 'Session' "PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition) on $env:COMPUTERNAME; kit $KitPath; scripts $ScriptsPath; work $WorkRoot"
    $KitAudit = Join-Path $KitPath 'Base-Audit.xml'
    # The kit's GUID in the form the parser returns (lower case, no braces) and a made-up Audit label for the fake events
    $Script:TestGuid = (Get-Content -LiteralPath (Join-Path $KitPath 'PolicyGuid.txt') -Raw).Trim().Trim('{}').ToLowerInvariant()
    $Script:TestLabel = 'GPO-AUDIT-2099.1.1.1'
    $KitOptions = Get-WdacPolicyOptions $KitAudit

    # ------------------------------------------------------------ 1. paths
    # This computer's \Device\HarddiskVolumeN -> drive map; $CDev is the device name of the system drive
    $Map = Get-WdacDeviceMap
    $CDev = @($Map.Keys | Where-Object { $Map[$_] -ieq $env:SystemDrive }) | Select-Object -First 1
    Assert-That ([bool]$CDev) 'Device map' "$($Map.Count) drive(s); $env:SystemDrive = $CDev"
    # Path forms that 3076 events carry, each with the drive path it must become
    $Cases = @(
        @("$CDev\Program Files\App\app.exe", "$env:SystemDrive\Program Files\App\app.exe"),
        @('\??\C:\Tools\x.exe', 'C:\Tools\x.exe'),
        @('\SystemRoot\System32\drivers\x.sys', (Join-Path $env:SystemRoot 'System32\drivers\x.sys')),
        @('System32\drivers\y.sys', (Join-Path $env:SystemRoot 'System32\drivers\y.sys'))
    )
    foreach ($Case in $Cases) { $Got = ConvertTo-WdacDosPath $Case[0] $Map; Assert-That ($Got -ieq $Case[1]) 'Path conversion' "$($Case[0]) -> $Got" }
    $P1 = ConvertTo-WdacPortablePath 'C:\Users\jdoe.TESTDOM\AppData\Local\x.exe'; $P2 = ConvertTo-WdacPortablePath 'C:\Users\Public\x.exe'
    Assert-That ($P1 -eq '%USERPROFILE%\AppData\Local\x.exe' -and $P2 -eq 'C:\Users\Public\x.exe') 'User names removed from text' "$P1 | $P2 (Public kept)"

    # ------------------------------------------------------------ 2. + 3. events and the de-conflicted plan against the kit base
    # Up to two real third-party files on disk (Git for Windows, PowerShell 7) to build rules from
    $Real = @(@(foreach ($Cand in @("$env:ProgramFiles\Git\cmd\git.exe", "$env:ProgramFiles\Git\usr\bin\ls.exe", "$env:ProgramFiles\PowerShell\7\pwsh.exe", "$env:ProgramFiles\Git\usr\bin\cat.exe")) { if (Test-Path -LiteralPath $Cand -PathType Leaf) { $Cand } }) | Select-Object -First 2)
    # A program in the operator's profile (if any) proves that its path never reaches the policy text
    $Claude = @(Get-Command claude -CommandType Application -ErrorAction SilentlyContinue | Where-Object { $_.Source -match '(?i)\\Users\\.*\.exe$' } | Select-Object -First 1 | ForEach-Object { $_.Source })
    $Real = @($Real) + @($Claude)
    if (-not $Real.Count) { throw 'STOP: no third-party program found to build rules from (Git for Windows or PowerShell 7 expected). Nothing was changed.' }
    $Driver = Join-Path $env:SystemRoot 'System32\drivers\null.sys'
    $Capcom = 'FAA08CB609A5B7BE6BFDB61F1E4A5E8ADF2F5A1D2492F262483DF7326934F5D4'   # ID_DENY_CAPCOM_SHA256_0_0, kernel scenario of the kit
    $T0 = (Get-Date).AddMinutes(-30)
    $Recs = New-Object System.Collections.Generic.List[object]
    # One case per event: a real file twice (merged), a file the kit denies by name, the kernel-denied capcom hash in kernel
    # and in user mode, a missing file, an excluded file, a temp file in a user profile, drivers of a denied and of another
    # signer, and an event of another policy (left out). The expected action per file is in $Want below.
    $First = $Real[0]; $FirstFlat = (Get-FileHash -LiteralPath $First -Algorithm SHA256).Hash
    foreach ($R in @(New-AuditEvent -File ($First -replace '^[A-Za-z]:', $CDev) -Flat256 $FirstFlat -Ofn (Split-Path -Leaf $First) -Publisher 'Test Publisher' -Time $T0)) { $Recs.Add($R) }
    foreach ($R in @(New-AuditEvent -File ($First -replace '^[A-Za-z]:', $CDev) -Flat256 $FirstFlat -Ofn (Split-Path -Leaf $First) -Publisher 'Test Publisher' -Time $T0.AddMinutes(5))) { $Recs.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\AddInProcess.exe' -Ofn 'AddInProcess.exe' -Version '4.8.9032.0' -Publisher 'Microsoft Corporation')) { $Recs.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Drivers\capcom.sys' -Kernel -Sha256 $Capcom -Ofn 'capcom.sys')) { $Recs.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Tools\capcom-user.dll' -Sha256 $Capcom -Ofn 'capcom-user.dll')) { $Recs.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Program Files\Gone\gone.exe' -Ofn 'gone.exe')) { $Recs.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Tools\evil.exe' -Ofn 'evil.exe')) { $Recs.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Users\jdoe.TESTDOM\AppData\Local\Temp\setup-helper.exe' -Ofn 'setup-helper.exe')) { $Recs.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Drivers\sandbox.sys' -Kernel -Ofn 'sandbox.sys' -Version '1.0.0.0' -Publisher 'Agnitum Ltd.')) { $Recs.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Drivers\sandbox2.sys' -Kernel -Ofn 'sandbox.sys' -Version '1.0.0.0' -Publisher 'Other Corp')) { $Recs.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Tools\other-policy.exe' -Ofn 'other-policy.exe' -Guid '11111111-2222-3333-4444-555555555555' -Label 'SOMETHING-ELSE')) { $Recs.Add($R) }
    $Events = ConvertFrom-WdacCiEvents $Recs.ToArray() $Map
    Assert-That ($Events.Count -eq 11) 'Events: one object per 3076' "$($Events.Count) of 11 (3089 records joined, not counted)"
    $E1 = $Events | Where-Object { $_.File -ieq $First } | Select-Object -First 1
    Assert-That ($E1 -and $E1.Publisher -eq 'Test Publisher' -and $E1.PolicyGuid -eq $TestGuid -and $E1.Scenario -eq 'User') 'Events: 3089 joined, GUID normalized' "$($E1.File) - publisher '$($E1.Publisher)', GUID $($E1.PolicyGuid), $($E1.Scenario)"
    $EU = $Events | Where-Object { $_.File -like '*gone.exe' } | Select-Object -First 1
    Assert-That ($EU -and -not $EU.Publisher -and @($EU.Signers).Count -eq 0) "Events: 'Unknown' publisher = unsigned" "gone.exe publisher '$($EU.Publisher)'"
    # Only the events of this Audit package (GUID + label), as Invoke-WdacHarvest selects them
    $Mine = @($Events | Where-Object { $_.PolicyGuid -eq $TestGuid -and $_.PolicyId -eq $TestLabel })
    # The thresholds prove the kit's deny rules and denied signers were read, not their exact count
    $Index = Get-WdacDenyIndex $KitAudit
    Assert-That ($Index.HashIds.Count -gt 1000 -and $Index.Names.Count -gt 50) 'Deny index of the kit base' "$($Index.HashIds.Count) deny hash(es), $($Index.Names.Count) name entries (deny rules + denied signers)"
    $Plan = Get-WdacHarvestPlan $Mine $Index '(?i)\\evil\.exe$'
    $ByName = @{}; foreach ($It in $Plan) { $ByName[(Split-Path -Leaf $It.File).ToLowerInvariant()] = $It }
    # Expected plan action per file name (FromFile / FromEvent / Denied / Excluded)
    $Want = [ordered]@{
        (Split-Path -Leaf $First).ToLowerInvariant() = 'FromFile'; 'addinprocess.exe' = 'Denied'; 'capcom.sys' = 'Denied'; 'capcom-user.dll' = 'FromEvent'
        'gone.exe' = 'FromEvent'; 'evil.exe' = 'Excluded'; 'setup-helper.exe' = 'FromEvent'; 'sandbox.sys' = 'Denied'; 'sandbox2.sys' = 'FromEvent'
    }
    Assert-That ($Plan.Count -eq $Want.Count) 'Plan: one item per file' "$($Plan.Count) item(s) from $($Mine.Count) event(s) of $TestLabel (the other policy's event is not in the input)"
    foreach ($N in $Want.Keys) { $It = $ByName[$N]; Assert-That ($It -and $It.Action -eq $Want[$N]) "Plan: $N" "$(if ($It) { "$($It.Action) [$(@($It.Scenarios) -join ',')] $(@($It.Flags) -join '; ')$(if ($It.DenyRule) { ' - ' + $It.DenyRule })" } else { 'missing' }) (want $($Want[$N]))" }
    $It = $ByName[(Split-Path -Leaf $First).ToLowerInvariant()]
    Assert-That ($It.Events -eq 2 -and @($It.Flags) -notcontains 'changed since the event') 'Plan: two events of one file merged' "$($It.Events) event(s), flags: $(@($It.Flags) -join '; ')"
    Assert-That ("$($ByName['addinprocess.exe'].DenyRule)" -like 'ID_DENY_ADDINPROCESS*' -and "$($ByName['capcom.sys'].DenyRule)" -like 'ID_DENY_CAPCOM*file hash*' -and "$($ByName['sandbox.sys'].DenyRule)" -like 'ID_SIGNER_AGNITUM*denied signer*') 'Plan: deny rule named' "$($ByName['addinprocess.exe'].DenyRule) | $($ByName['capcom.sys'].DenyRule) | $($ByName['sandbox.sys'].DenyRule)"
    $Hp = $ByName['setup-helper.exe']
    Assert-That ($Hp.Display -eq '%USERPROFILE%\AppData\Local\Temp\setup-helper.exe' -and @($Hp.Flags) -contains 'user profile' -and @($Hp.Flags) -contains 'temporary or download folder' -and @($Hp.Flags) -contains 'unsigned' -and @($Hp.Flags) -contains 'not on disk') 'Plan: user-profile file flagged, name removed' "$($Hp.Display) - $(@($Hp.Flags) -join '; ')"
    Assert-That (@($ByName['capcom.sys'].Scenarios) -join ',' -eq 'Kernel' -and @($ByName['capcom-user.dll'].Scenarios) -join ',' -eq 'User') 'Plan: kernel and user scenarios kept apart' 'the kernel-only capcom hash deny does not touch the user-mode file with the same hash'

    # ------------------------------------------------------------ 4. hash rules from events
    # Two user-mode items from the plan plus a made-up kernel item, added to a copy of the kit twice: the first call must add
    # SHA1 + SHA256 per item in its scenario, the second call nothing
    $HashBase = Join-Path $WorkRoot 'hash-rules.xml'; Copy-Item -LiteralPath $KitAudit -Destination $HashBase -Force
    $Doc = New-Object System.Xml.XmlDocument; $Doc.Load($HashBase)
    $Items = @($ByName['gone.exe'], $ByName['capcom-user.dll'], [pscustomobject]@{ Key = 'k-drv'; Display = 'C:\Drivers\gonedrv.sys'; Hashes = @([pscustomobject]@{ Sha1 = ('E' * 40); Sha256 = ('F' * 64); Scenario = 'Kernel' }) })
    $Before = Get-ScenarioCounts $HashBase
    $Added = Add-WdacEventHashRules $Doc $Items
    $Again = Add-WdacEventHashRules $Doc $Items
    $Doc.Save($HashBase)
    $After = Get-ScenarioCounts $HashBase
    $Sum = (@($Added.Values) | Measure-Object -Sum).Sum
    Assert-That ($Sum -eq 6 -and @($Added.Values | Where-Object { $_ -ne 2 }).Count -eq 0) 'Hash rules: SHA1 + SHA256 per file' "$Sum rule(s): $(@($Added.Keys | ForEach-Object { "$(Split-Path -Leaf $_)=$($Added[$_])" }) -join ', ')"
    Assert-That (($After['12'] - $Before['12']) -eq 4 -and ($After['131'] - $Before['131']) -eq 2) 'Hash rules: right scenario' "user (12) +$($After['12'] - $Before['12']), kernel (131) +$($After['131'] - $Before['131'])"
    Assert-That (@($Again.Values | Where-Object { $_ -gt 0 }).Count -eq 0) 'Hash rules: never twice' "second run added $(@($Again.Values | Measure-Object -Sum).Sum)"
    $Msgs = Test-WdacPolicySchema $HashBase
    Assert-That ($Msgs.Count -eq 0) 'Hash rules: schema' "$($Msgs.Count) message(s)$(if ($Msgs.Count) { ': ' + $Msgs[0] })"

    # ------------------------------------------------------------ 5. a whole harvest, then a clean screening (scratch folders)
    # Scratch Source and Harvest folders under -WorkRoot; a copy of the kit plays the published Audit package's XML
    $Src = Join-Path $WorkRoot 'Source'; $HRoot = Join-Path $WorkRoot 'Harvest'
    New-Item -Path $Src, $HRoot -ItemType Directory -Force | Out-Null
    $AuditXml = Join-Path $WorkRoot 'published-audit.xml'; Copy-Item -LiteralPath $KitAudit -Destination $AuditXml -Force
    # Events for run 1: the real files and null.sys (rules from the file), missing files (hash rules from the event), a denied,
    # an excluded and another policy's file
    $Recs2 = New-Object System.Collections.Generic.List[object]
    foreach ($F in $Real) { foreach ($R in @(New-AuditEvent -File $F -Flat256 (Get-FileHash -LiteralPath $F -Algorithm SHA256).Hash -Ofn (Split-Path -Leaf $F) -Publisher 'Test Publisher')) { $Recs2.Add($R) } }
    foreach ($R in @(New-AuditEvent -File $Driver -Kernel -Flat256 (Get-FileHash -LiteralPath $Driver -Algorithm SHA256).Hash -Ofn 'null.sys' -Publisher 'Microsoft Windows')) { $Recs2.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Windows\System32\drivers\gonedrv.sys' -Kernel -Ofn 'gonedrv.sys')) { $Recs2.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Program Files\Gone\gone.exe' -Ofn 'gone.exe')) { $Recs2.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Users\jdoe.TESTDOM\AppData\Local\Temp\setup-helper.exe' -Ofn 'setup-helper.exe')) { $Recs2.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\AddInProcess.exe' -Ofn 'AddInProcess.exe' -Version '4.8.9032.0' -Publisher 'Microsoft Corporation')) { $Recs2.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Tools\evil.exe' -Ofn 'evil.exe')) { $Recs2.Add($R) }
    foreach ($R in @(New-AuditEvent -File 'C:\Tools\other-policy.exe' -Ofn 'other-policy.exe' -Guid '11111111-2222-3333-4444-555555555555' -Label 'SOMETHING-ELSE')) { $Recs2.Add($R) }
    # The inputs 5_1_GPO_harvest_audit_events.ps1 gathers for Invoke-WdacHarvest; NoConfirm skips the Y/N prompt
    $Common = @{
        MsiRecords = @(); DeviceMap = $Map; PolicyGuid = "{$TestGuid}"; AuditVersion = '2099.1.1.1'; AuditLabel = $TestLabel; AuditGpoName = 'Test - AppControl Audit'
        AuditXml = $AuditXml; BaseXml = $AuditXml; Window = [ordered]@{ Since = 'LastBoot'; Start = $T0.ToString('o') }; Level = 'FilePublisher'; Fallback = @('Hash')
        ExcludedAppPattern = '(?i)\\evil\.exe$'; ReportOnly = $false; NoConfirm = $true; SourceDir = $Src; HarvestRoot = $HRoot
        WorkerPath = (Join-Path $ScriptsPath 'WDAC-Harvest-Worker.ps1'); Prefix = 'PAW-WDAC-GPO'
    }
    # Run 1: files left to allow -> RulesBuilt -> Source\Base-Audit-Merged.xml
    $C1 = $Common.Clone(); $C1.Results = New-WdacResults; $C1.Records = $Recs2.ToArray(); $C1.Stamp = 'run1'; $C1.HarvestDir = Join-Path $HRoot 'run1'
    $Rec1 = Invoke-WdacHarvest $C1
    $Fails = @($C1.Results | Where-Object { $_.Status -eq 'FAIL' })
    $Merged = Join-Path $Src 'Base-Audit-Merged.xml'
    Assert-That ($Rec1.Result -eq 'RulesBuilt' -and $Fails.Count -eq 0 -and (Test-Path -LiteralPath $Merged)) 'Harvest: rules built' "result $($Rec1.Result); $($Rec1.Files.Total) file(s): $($Rec1.Files.FromFile) from file, $($Rec1.Files.FromEvent) from event, $($Rec1.Files.Denied) denied, $($Rec1.Files.Excluded) excluded; $($Rec1.Files.RulesAdded) rule(s)$(if ($Fails) { '; FAIL: ' + (@($Fails | ForEach-Object { "$($_.Check): $($_.Detail)" }) -join ' | ') })"
    # The harvest's own non-OK rows are copied as INFO for the reader (a FAIL among them already failed the check above)
    foreach ($Row in @($C1.Results | Where-Object { $_.Status -ne 'OK' })) { Add-TestResult 'INFO' "Harvest row [$($Row.Status)] $($Row.Check)" $Row.Detail }
    # The merged policy: base options and rules kept, no user name, new rules in both scenarios, record and evidence written
    if (Test-Path -LiteralPath $Merged) {
        $MO = Get-WdacPolicyOptions $Merged
        Assert-That (($MO -join '|') -eq ($KitOptions -join '|')) 'Harvest: options of the base kept' "$($MO.Count) option(s)$(if (Test-WdacFilePathProtectionOff $MO) { ', option 18 kept' })"
        $Lost = Get-WdacMissingRules $AuditXml $Merged
        Assert-That ($Lost.Count -eq 0) 'Harvest: every base rule kept' "$($Lost.Count) missing"
        $Text = [IO.File]::ReadAllText($Merged)
        Assert-That ($Text -notmatch '(?i)\\Users\\jdoe' -and $Text -notmatch ('(?i)' + [regex]::Escape("\Users\$env:USERNAME"))) 'Harvest: no user name in the policy' 'C:\Users\<name> appears nowhere (rule text uses %USERPROFILE%)'
        $SB = Get-ScenarioCounts $AuditXml; $SM = Get-ScenarioCounts $Merged
        Assert-That ($SM['12'] -gt $SB['12'] -and $SM['131'] -gt $SB['131']) 'Harvest: rules in both scenarios' "user (12) $($SB['12']) -> $($SM['12']), kernel (131) $($SB['131']) -> $($SM['131'])"
        # The driver on disk (null.sys, audited in the kernel scenario) must get a rule the KERNEL scenario (131) allows: a
        # FileAttrib for null.sys referenced by a signer that scenario 131 allows (the rule worker once put it in 12 only)
        $MD = New-Object System.Xml.XmlDocument; $MD.Load($Merged)
        $MN = New-Object System.Xml.XmlNamespaceManager $MD.NameTable; $MN.AddNamespace('s', 'urn:schemas-microsoft-com:sipolicy')
        $NullAttr = @($MD.SelectNodes("//s:FileRules/s:FileAttrib[@FileName='null.sys']", $MN) | ForEach-Object { $_.ID })
        $K131 = @($MD.SelectNodes("//s:SigningScenario[@Value='131']//s:AllowedSigner", $MN) | ForEach-Object { $_.SignerId })
        $KHit = @($MD.SelectNodes('//s:Signers/s:Signer', $MN) | Where-Object { $K131 -contains $_.ID -and @($_.SelectNodes('s:FileAttribRef', $MN) | Where-Object { $NullAttr -contains $_.RuleID }).Count })
        Assert-That ($KHit.Count -gt 0) 'Harvest: driver rule in the kernel scenario' "null.sys FileAttrib $($NullAttr -join ', '); kernel-scenario signers referencing it: $($KHit.Count)"
        Assert-That ($Rec1.Outputs.AuditMergedSha256 -eq (Get-FileHash -LiteralPath $Merged -Algorithm SHA256).Hash -and (Test-Path -LiteralPath (Join-Path $HRoot 'latest.json'))) 'Harvest: record' "harvest.json + latest.json; AuditMergedSha256 matches the file"
        $Md = [IO.File]::ReadAllText($Rec1.Outputs.EvidenceMd)
        Assert-That ($Md -notmatch '(?i)\\Users\\jdoe' -and $Md -match 'Denied' -and $Md -match 'Excluded') 'Harvest: evidence' "$($Rec1.Outputs.EvidenceMd) - no user name, denied and excluded files listed"
    }
    # A screening that finds nothing of this package to allow: CLEAN -> Base-Enforce.xml
    $C2 = $Common.Clone(); $C2.Results = New-WdacResults; $C2.Records = @(New-AuditEvent -File 'C:\Tools\other-policy.exe' -Guid '11111111-2222-3333-4444-555555555555' -Label 'SOMETHING-ELSE'); $C2.Stamp = 'run2'; $C2.HarvestDir = Join-Path $HRoot 'run2'
    $Rec2 = Invoke-WdacHarvest $C2
    $Enf = Join-Path $Src 'Base-Enforce.xml'
    $Fails = @($C2.Results | Where-Object { $_.Status -eq 'FAIL' })
    Assert-That ($Rec2.Result -eq 'Clean' -and $Fails.Count -eq 0 -and (Test-Path -LiteralPath $Enf)) 'Clean screening: Base-Enforce.xml' "result $($Rec2.Result)$(if ($Fails) { '; FAIL: ' + (@($Fails | ForEach-Object { "$($_.Check): $($_.Detail)" }) -join ' | ') })"
    # Base-Enforce.xml: options = the Audit options minus Audit Mode, and no rule missing or added in either direction
    if (Test-Path -LiteralPath $Enf) {
        $EO = Get-WdacPolicyOptions $Enf
        $WantE = @($KitOptions | Where-Object { $_ -ne 'Enabled:Audit Mode' })
        Assert-That (($EO -join '|') -eq ($WantE -join '|')) 'Clean screening: options = Audit minus Audit Mode' "$($EO.Count) option(s)$(if (Test-WdacFilePathProtectionOff $EO) { ', option 18 kept' })"
        $D1 = Get-WdacMissingRules $AuditXml $Enf; $D2 = Get-WdacMissingRules $Enf $AuditXml
        Assert-That ($D1.Count -eq 0 -and $D2.Count -eq 0) 'Clean screening: same rules' "missing $($D1.Count), added $($D2.Count)"
    }
    # A -ReportOnly preview (also CLEAN here) keeps its own record but must NOT replace latest.json, the record step 1 trusts
    $Latest = Join-Path $HRoot 'latest.json'
    $LatestBefore = if (Test-Path -LiteralPath $Latest) { (Get-FileHash -LiteralPath $Latest -Algorithm SHA256).Hash } else { '' }
    $C3 = $C2.Clone(); $C3.Results = New-WdacResults; $C3.ReportOnly = $true; $C3.Stamp = 'run3'; $C3.HarvestDir = Join-Path $HRoot 'run3'
    $Rec3 = Invoke-WdacHarvest $C3
    $LatestAfter = if (Test-Path -LiteralPath $Latest) { (Get-FileHash -LiteralPath $Latest -Algorithm SHA256).Hash } else { '' }
    $OwnRecord = Test-Path -LiteralPath (Join-Path $C3.HarvestDir 'harvest.json')
    Assert-That ($Rec3.Result -eq 'Clean' -and $Rec3.ReportOnly -and $OwnRecord -and $LatestBefore -and $LatestAfter -eq $LatestBefore) 'ReportOnly: latest.json unchanged' "result $($Rec3.Result), own harvest.json $OwnRecord, latest.json unchanged $($LatestAfter -eq $LatestBefore)"

    # ------------------------------------------------------------ 6. the gate refuses what it must
    # Flip option 18 on a copy of the merged policy (remove it when the kit has it, add it when not): the Audit gate must
    # FAIL its options row
    if (Test-Path -LiteralPath $Merged) {
        $No18 = Join-Path $WorkRoot 'gate-no-option18.xml'; Copy-Item -LiteralPath $Merged -Destination $No18 -Force
        if (Test-WdacFilePathProtectionOff $KitOptions) { Set-RuleOption -FilePath $No18 -Option 18 -Delete } else { Set-RuleOption -FilePath $No18 -Option 18 }
        $G = New-WdacResults; [void](Test-WdacHarvestOutput $G $No18 $AuditXml "{$TestGuid}" 'Audit' $WorkRoot)
        $Row = $G | Where-Object { $_.Check -like '*options' } | Select-Object -First 1
        Assert-That ($Row.Status -eq 'FAIL') 'Gate: option 18 changed = FAIL' "$($Row.Detail)"
    }
    # One extra hash rule in a copy of Base-Enforce.xml: the Enforce gate must FAIL 'same rules as the screened Audit'
    if (Test-Path -LiteralPath $Enf) {
        $Extra = Join-Path $WorkRoot 'gate-enforce-extra-rule.xml'; Copy-Item -LiteralPath $Enf -Destination $Extra -Force
        $D = New-Object System.Xml.XmlDocument; $D.Load($Extra)
        [void](Add-WdacEventHashRules $D @([pscustomobject]@{ Key = 'x'; Display = 'C:\Tools\sneaky.exe'; Hashes = @([pscustomobject]@{ Sha1 = ('1' * 40); Sha256 = ('2' * 64); Scenario = 'User' }) }))
        $D.Save($Extra)
        $G = New-WdacResults; [void](Test-WdacHarvestOutput $G $Extra $AuditXml "{$TestGuid}" 'Enforce' $WorkRoot)
        $Row = $G | Where-Object { $_.Check -like '*same rules as the screened Audit' } | Select-Object -First 1
        Assert-That ($Row.Status -eq 'FAIL') 'Gate: Enforce with an extra rule = FAIL' "$($Row.Detail)"
    }

    # ------------------------------------------------------------ 7. real events of this computer (read-only)
    # The newest 400 3076 / 3089 records: each 3076 must give a file, a well-formed GUID and a scenario. No events or no
    # access to the log is a WARN, not a FAIL.
    try {
        $RealRecs = @(Get-WinEvent -FilterHashtable @{ LogName = $WdacCiLog; Id = 3076, 3089 } -MaxEvents 400 -ErrorAction Stop)
        $RealEv = ConvertFrom-WdacCiEvents $RealRecs $Map
        $Bad = @($RealEv | Where-Object { -not $_.File -or $_.PolicyGuid -notmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -or $_.Scenario -notin 'User', 'Kernel' })
        $Labels = @($RealEv | Group-Object PolicyId | ForEach-Object { "$($_.Name) x$($_.Count)" })
        Assert-That ($Bad.Count -eq 0) 'Real 3076 events parse' "$($RealEv.Count) event(s) from the last $($RealRecs.Count) records; policies: $($Labels -join '; ')$(if ($Bad.Count) { "; $($Bad.Count) unreadable" })"
    }
    catch { if ("$($_.FullyQualifiedErrorId)" -like 'NoMatchingEventsFound*') { Add-TestResult 'WARN' 'Real 3076 events parse' 'no 3076 / 3089 in the CodeIntegrity log of this computer' } else { Add-TestResult 'WARN' 'Real 3076 events parse' "could not read the log: $($_.Exception.Message)" } }
}
# Any STOP or unexpected error ends the run as one FAIL row, with the line it came from
catch { Add-TestResult 'FAIL' 'Stopped' "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
finally {
    # Results CSV (once -WorkRoot exists), console table and verdict; stop the transcript only if this test started it
    if (Test-Path -LiteralPath $WorkRoot) { $Csv = Join-Path $WorkRoot 'Test-WdacHarvest.csv'; $Results | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding UTF8 }
    $Results | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
    $Fail = @($Results | Where-Object { $_.Status -eq 'FAIL' }).Count; $Warn = @($Results | Where-Object { $_.Status -eq 'WARN' }).Count
    if ($Fail) { Write-Host "Harvest test: FAILED - $Fail fail, $Warn warning(s). Results: $Csv" -ForegroundColor Red }
    elseif ($Warn) { Write-Host "Harvest test: PASSED with $Warn warning(s). Results: $Csv" -ForegroundColor Yellow }
    else { Write-Host "Harvest test: PASSED. Results: $Csv" -ForegroundColor Green }
    if ($Started) { try { Stop-Transcript | Out-Null } catch { } }
}
# Exit code 1 when any check FAILED, for automation
if (@($Results | Where-Object { $_.Status -eq 'FAIL' }).Count) { exit 1 }
