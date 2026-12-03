<#
.SYNOPSIS
    Proves that one App Control (WDAC) policy kit and the GPO step scripts work unchanged in any domain and OU
    (enclave), without changing anything in Active Directory, SYSVOL or App Control on this computer.

.DESCRIPTION
    Runs the real GPO step scripts against the policy kit (Base-Audit.xml, PolicyGuid.txt, SHA256SUMS.txt) in two
    simulated domains with different names and OUs, and checks what each step reports and publishes.

    What it proves:
      1. Kit: hashes match SHA256SUMS.txt, one GUID (PolicyID = BasePolicyID = PolicyGuid.txt), Audit Mode ON,
         the XML compiles, no user-profile rule; its options (option 18 included) survive every step.
      2. Helpers: OU-in-domain check, GPO names (set, derived from the OU, clash), GPO paths per domain, the
         portability gate, the FilePath folder check and its option-18 wording, rule comparison of identical
         policies (an empty list, not a 1-item array).
      3. Steps, unchanged, in each simulated domain: 0; 1 -Mode Audit, 2 -Mode Audit, 4 -Mode Audit, 3 Audit, 4;
         a second Audit build keeps every published rule; 1 -Mode Enforce stops without Base-Enforce.xml, is
         refused without a screening and builds after a clean one with options = kit options minus Audit Mode;
         2 -Mode Enforce, 4, 3 Enforce, 4. In the first domain also: 5_1 stops and writes nothing (this device
         does not run the simulated package), and step 5's FilePath rows.
      4. Target OU and GPO names: in one domain both are empty (the OU is this computer's, the GPOs are named
         after it); in the other both are set in GPO-Settings.psd1 while this computer sits in another OU, and
         the settings win. -TargetOU typed without quotes works.
      5. Refused with nothing changed: the other domain's OU, a container, identical GPO names, a publish without
         confirmation, a policy with a user-profile rule, and (first domain) a publish into a GPO that carries
         another policy GUID, which step 0 also FAILs.
      6. Both domains get identical policy content; each SYSVOL payload names only its own domain.

    How it stays safe:
      - Every AD and Group Policy command the steps call, plus Get-CimInstance (domain membership) and Read-Host
        (Y/N prompts), is replaced by an in-memory stand-in. The test refuses to run any step unless each name
        resolves to its stand-in, and removes the stand-ins at the end.
      - Each simulated domain's SYSVOL is a folder under -WorkRoot, reached through the \\localhost\<drive>$
        administrative share. The steps get settings whose WdacRoot and GpoRoot are under -WorkRoot too.
      - The real domain's GPOs, the links on this computer's OU and the App Control policies CiTool lists on this
        computer are snapshotted before and after; the run FAILs unless both snapshots are identical.

    Results: a console table, <WorkRoot>\Test-WdacGpoPortability.csv and a transcript next to it. -WorkRoot is
    kept for review. Exit code 1 on any FAIL.

.PARAMETER KitPath
    Folder that holds the policy kit: Base-Audit.xml, PolicyGuid.txt and SHA256SUMS.txt. Default: ..\..\policy
    (the repo's policy folder). Point it at a kit copied into an enclave to test that copy.

.PARAMETER ScriptsPath
    Folder that holds the GPO step scripts, their helpers and GPO-Settings.psd1. Default: ..\scripts
    (gpo\scripts). The steps run from per-domain copies under -WorkRoot.

.PARAMETER WorkRoot
    Work folder for the run: the simulated SYSVOL of each domain, per-domain copies of the kit and the scripts,
    packages, step logs, the results CSV and the transcript. Created if missing and kept afterwards.
    Default: %TEMP%\WDAC-GPO-Portability-<yyyyMMdd-HHmmss>. Use a path on a local drive whose administrative
    share is reachable, and keep it short: Windows PowerShell 5.1 cannot write the simulated SYSVOL paths past
    260 characters.

.EXAMPLE
    .\tests\Test-WdacGpoPortability.ps1
    Run from gpo in an elevated console: kit ..\policy, scripts ..\scripts, results in %TEMP%.

.EXAMPLE
    .\tests\Test-WdacGpoPortability.ps1 -KitPath D:\kit
    Tests a kit copied into an enclave against the step scripts of this repo.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-WdacGpoPortability.ps1 -WorkRoot C:\T\port
    Runs in Windows PowerShell 5.1 with a short work folder, so the simulated SYSVOL paths stay under 260 characters.

.OUTPUTS
    None to the pipeline. Writes <WorkRoot>\Test-WdacGpoPortability.csv (Status OK / INFO / WARN / FAIL, Check,
    Detail) once -WorkRoot exists, and Test-WdacGpoPortability.log (transcript) next to it.
    Exit code 1 when any check FAILED.

.NOTES
    File:      Test-WdacGpoPortability.ps1
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-11-02
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated (the GPO scripts refuse to start otherwise), on a
               domain-joined computer whose account is in AD; RSAT ActiveDirectory and GroupPolicy modules,
               ConfigCI, CiTool.exe, and the administrative share of the -WorkRoot drive.
    Results:   139 checks, 0 FAIL in Windows PowerShell 5.1 and in PowerShell 7 (2026-12-01).
    Repo:      https://github.com/dcodev1702/WDAC-Win11-PAW-STIG (gpo/tests)
    ASCII-only source.

.LINK
    https://github.com/dcodev1702/WDAC-Win11-PAW-STIG/blob/main/gpo/README.md
#>

param(
    [string]$KitPath = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'policy'),
    [string]$ScriptsPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts'),
    [string]$WorkRoot = (Join-Path $env:TEMP ('WDAC-GPO-Portability-' + (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
$ErrorActionPreference = 'Stop'
# Every check adds one row (Status, Check, Detail); Assert-That turns a condition into OK or FAIL
$Results = New-Object System.Collections.Generic.List[object]
function Add-TestResult([string]$Status, [string]$Check, [string]$Detail) { $Results.Add([pscustomobject]@{ Status = $Status; Check = $Check; Detail = $Detail }) }
function Assert-That([bool]$Condition, [string]$Check, [string]$Detail) { Add-TestResult $(if ($Condition) { 'OK' } else { 'FAIL' }) $Check $Detail }

# Real state that must not change: GPOs of the domain, links on this computer's OU, App Control policies on this computer
function Get-WdacRealState([string]$OU) {
    $Lines = New-Object System.Collections.Generic.List[string]
    # Module-qualified names (GroupPolicy\...) reach the real cmdlets even while the stand-ins below are defined
    foreach ($G in @(GroupPolicy\Get-GPO -All | Sort-Object Id)) { $Lines.Add("GPO $($G.Id) '$($G.DisplayName)' modified $($G.ModificationTime.ToString('o')) ds $($G.Computer.DSVersion) sysvol $($G.Computer.SysvolVersion) $($G.GpoStatus)") }
    foreach ($L in @((GroupPolicy\Get-GPInheritance -Target $OU).GpoLinks)) { $Lines.Add("LINK '$($L.DisplayName)' enabled $($L.Enabled) order $($L.Order)") }
    foreach ($P in @((& (Join-Path $env:SystemRoot 'System32\CiTool.exe') --list-policies -json | ConvertFrom-Json).Policies | Sort-Object PolicyID)) { $Lines.Add("CI $($P.PolicyID) v$($P.VersionString) enforced $($P.IsEnforced)") }
    return , $Lines.ToArray()
}

# Kit Base-Audit.xml plus one extra allow rule (FilePath in a named user profile, or a hash rule whose FriendlyName names one)
function New-WdacTestXml([string]$Source, [string]$Dest, [string]$FilePath, [string]$FriendlyName) {
    $NsUri = 'urn:schemas-microsoft-com:sipolicy'
    $D = New-Object System.Xml.XmlDocument; $D.Load($Source)
    $Rule = $D.CreateElement('Allow', $NsUri)
    $Rule.SetAttribute('ID', 'ID_ALLOW_PORTABILITY_TEST'); $Rule.SetAttribute('FriendlyName', $FriendlyName)
    if ($FilePath) { $Rule.SetAttribute('FilePath', $FilePath) } else { $Rule.SetAttribute('Hash', ('AB' * 32)) }
    [void]$D.SiPolicy.FileRules.AppendChild($Rule)
    # Reference the new rule from the user-mode signing scenario (Value 12) so it is an active allow rule
    $Ns = New-Object System.Xml.XmlNamespaceManager $D.NameTable; $Ns.AddNamespace('s', $NsUri)
    $Refs = $D.SelectSingleNode("/s:SiPolicy/s:SigningScenarios/s:SigningScenario[@Value='12']/s:ProductSigners/s:FileRulesRef", $Ns)
    $Ref = $D.CreateElement('FileRuleRef', $NsUri); $Ref.SetAttribute('RuleID', 'ID_ALLOW_PORTABILITY_TEST'); [void]$Refs.AppendChild($Ref)
    $D.Save($Dest)
}

# Runs one GPO script in this session (the stand-ins apply), returns exit code, output and the rows of its results CSV
function Invoke-WdacStep([string]$Script, [hashtable]$Arguments = @{}) {
    Start-Sleep -Milliseconds 1100   # results files are stamped to the second
    $ErrorActionPreference = 'Continue'   # as in an operator's console; the scripts must not inherit this test's 'Stop'
    $global:LASTEXITCODE = 0
    $Out = & $Script @Arguments *>&1 | Out-String -Width 4000
    $Code = $LASTEXITCODE
    # The newest <step>-*.csv in <GpoRoot>\Logs of the current simulated domain is this run's results file
    $Csv = Get-ChildItem -LiteralPath (Join-Path $Global:WdacSim.GpoRoot 'Logs') -Filter "$([IO.Path]::GetFileNameWithoutExtension($Script))-*.csv" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
    [pscustomobject]@{ ExitCode = $Code; Output = $Out; Rows = $(if ($Csv) { @(Import-Csv -LiteralPath $Csv.FullName) } else { @() }) }
}
# The FAIL rows of one step as 'Check: Detail | ...' (empty when there are none)
function Format-Fails($Step) { (@($Step.Rows | Where-Object { $_.Status -eq 'FAIL' }) | ForEach-Object { "$($_.Check): $($_.Detail)" }) -join ' | ' }

# Commands the GPO scripts call that read or change AD / Group Policy / this computer's identity, plus ones they must never call
$Guarded = 'Get-ADDomain', 'Get-ADDomainController', 'Get-ADOrganizationalUnit', 'Get-ADComputer', 'Get-ADObject', 'Set-ADObject',
           'New-ADObject', 'Remove-ADObject', 'Get-GPO', 'New-GPO', 'Remove-GPO', 'Set-GPRegistryValue', 'Get-GPRegistryValue',
           'Get-GPPermission', 'Set-GPPermission', 'Get-GPInheritance', 'New-GPLink', 'Set-GPLink', 'Remove-GPLink', 'Invoke-GPUpdate',
           'Get-CimInstance', 'Read-Host'
# Get-CimInstance answers the domain-membership query; Read-Host answers every Y/N prompt of a step with N
$Started = $false   # true once the transcript runs, so finally stops only a transcript this test started
try {
    # ------------------------------------------------------------ preconditions (only -WorkRoot is created before they pass: the share check needs it)
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'STOP: run elevated - the GPO scripts refuse to start otherwise. Nothing was changed.' }
    $KitFiles = 'Base-Audit.xml', 'PolicyGuid.txt'
    foreach ($F in $KitFiles + 'SHA256SUMS.txt') { if (-not (Test-Path -LiteralPath (Join-Path $KitPath $F))) { throw "STOP: kit file $F not found in $KitPath. Nothing was changed." } }
    foreach ($F in '0_GPO_pre-flight.ps1', '1_GPO_build_packages.ps1', '2_GPO_create_gpos.ps1', '3_GPO_set_mode.ps1', '4_GPO_validate_gpos.ps1', '5_GPO_validate_endpoint.ps1', '5_1_GPO_harvest_audit_events.ps1', 'WDAC-Harvest.ps1', 'WDAC-GPO-Common.ps1', 'GPO-Settings.psd1') {
        if (-not (Test-Path -LiteralPath (Join-Path $ScriptsPath $F))) { throw "STOP: $F not found in $ScriptsPath. Nothing was changed." }
    }
    # PowerShell 7: GroupPolicy loads without the edition check, ConfigCI through the Windows PowerShell compatibility session
    if ($PSVersionTable.PSEdition -eq 'Core') {
        Import-Module GroupPolicy -SkipEditionCheck -WarningAction SilentlyContinue 3>$null
        Import-Module ConfigCI -UseWindowsPowerShell -WarningAction SilentlyContinue 3>$null
    }
    else { Import-Module GroupPolicy; Import-Module ConfigCI }
    Import-Module ActiveDirectory -WarningAction SilentlyContinue 3>$null
    # The helpers the steps use, dot-sourced so the test can call them directly
    . (Join-Path $ScriptsPath 'WDAC-GPO-Common.ps1')
    New-Item -Path $WorkRoot -ItemType Directory -Force | Out-Null
    $WorkRoot = (Resolve-Path -LiteralPath $WorkRoot).ProviderPath
    # UNC form of -WorkRoot (\\localhost\C$\...): the simulated SYSVOL is reached through it, like a real one over SMB
    $Share = '\\localhost\' + $WorkRoot.Substring(0, 1) + '$' + $WorkRoot.Substring(2)
    if (-not (Test-Path -LiteralPath $Share)) { throw "STOP: $Share is not reachable - the simulated SYSVOL needs the administrative share of drive $($WorkRoot.Substring(0, 2))." }
    Start-Transcript -Path (Join-Path $WorkRoot 'Test-WdacGpoPortability.log') | Out-Null
    $Started = $true
    Add-TestResult 'OK' 'Session' "PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition) as $([Security.Principal.WindowsIdentity]::GetCurrent().Name) on $env:COMPUTERNAME; kit $KitPath; scripts $ScriptsPath; work $WorkRoot"

    # ------------------------------------------------------------ 1. the kit
    # SHA256SUMS.txt lines: <64 hex digits> <file name>; each kit file must match its line
    $Sums = @{}
    foreach ($Line in Get-Content -LiteralPath (Join-Path $KitPath 'SHA256SUMS.txt')) { if ($Line -match '^([0-9A-Fa-f]{64})\s+(\S.*)$') { $Sums[$Matches[2].Trim()] = $Matches[1].ToUpper() } }
    foreach ($F in $KitFiles) {
        $H = (Get-FileHash -LiteralPath (Join-Path $KitPath $F) -Algorithm SHA256).Hash
        Assert-That ($Sums[$F] -eq $H) "Kit hash $F" $(if ($Sums[$F] -eq $H) { $H } else { "$H - SHA256SUMS.txt says '$($Sums[$F])'" })
    }
    $KitAudit = Join-Path $KitPath 'Base-Audit.xml'
    $KitAuditHash = (Get-FileHash -LiteralPath $KitAudit -Algorithm SHA256).Hash
    $Guid = (Get-Content -LiteralPath (Join-Path $KitPath 'PolicyGuid.txt') -Raw).Trim()
    Assert-That ($Guid -match '^\{[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}$') 'Kit PolicyGuid.txt' $Guid
    $D = New-Object System.Xml.XmlDocument; $D.Load($KitAudit); $S = $D.SiPolicy
    $KitOptions = Get-WdacPolicyOptions $KitAudit
    Assert-That ($S.PolicyID -ieq $Guid -and $S.BasePolicyID -ieq $Guid -and $S.PolicyType -eq 'Base Policy') 'Kit Base-Audit.xml identity' "v$($S.VersionEx), PolicyID = BasePolicyID = PolicyGuid.txt, $($S.PolicyType)"
    Assert-That ($KitOptions -contains 'Enabled:Audit Mode') 'Kit Base-Audit.xml mode' "options: $($KitOptions -join ', ')"
    # Option 18 is recorded, not required: the later checks expect every step to keep the kit's choice
    Assert-That (Test-WdacFilePathProtectionOff $KitOptions) 'Kit option 18' "the base must include $WdacOption18"
    foreach ($Row in (Get-WdacPortabilityFindings $KitAudit)) { Assert-That ($Row.Status -eq 'OK') "Kit $($Row.Check)" $Row.Detail }
    # Compile the kit into the work folder only (a .cip there is never deployed)
    $Cip = Join-Path $WorkRoot 'kit-Base-Audit.cip'
    ConvertFrom-CIPolicy -XmlFilePath $KitAudit -BinaryFilePath $Cip | Out-Null
    $Bytes = [IO.File]::ReadAllBytes($Cip)
    Assert-That ($Bytes.Length -gt 0) 'Kit Base-Audit.xml compiles' "$($Bytes.Length) bytes"

    # Files shared with the single-device scripts must stay byte-identical in all three folders (the STIG check above all:
    # it is the proof both flows hand to the user). A folder that isn't next to this one (scripts copied alone) is INFO.
    $Others = @('standalone\scripts' | ForEach-Object { Join-Path (Split-Path (Split-Path $ScriptsPath -Parent) -Parent) $_ })
    foreach ($F in '7_DISA_STIG_CHECK.ps1', 'WDAC-Confirm.ps1', 'WDAC-Version.ps1') {
        $Mine = Join-Path $ScriptsPath $F
        if (-not (Test-Path -LiteralPath $Mine)) { Assert-That $false "Shared $F" "missing in $ScriptsPath"; continue }
        $Copies = @($Others | ForEach-Object { Join-Path $_ $F } | Where-Object { Test-Path -LiteralPath $_ })
        if (-not $Copies.Count) { Add-TestResult 'INFO' "Shared $F" 'no standalone\scripts copies next to this folder - not compared'; continue }
        $Want = (Get-FileHash -LiteralPath $Mine -Algorithm SHA256).Hash
        $Diff = @($Copies | Where-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash -ne $Want })
        Assert-That ($Diff.Count -eq 0) "Shared $F identical" "$($Copies.Count + 1) copies$(if ($Diff) { '; differs: ' + ($Diff -join ', ') })"
    }

    # ------------------------------------------------------------ 2. helpers
    # OU-in-domain check against a made-up domain: its own OUs pass (any case, spaces); another domain, a look-alike
    # domain name and the domain root itself are refused
    $Dom2 = [pscustomobject]@{ DnsRoot = 'enclave2.example'; DN = 'DC=enclave2,DC=example'; PDC = 'dc01.enclave2.example'; NetBIOS = 'ENCLAVE2' }
    $V = Resolve-WdacTargetOU @{ TargetOU = 'OU=PAWs,DC=enclave2,DC=example' } $Dom2
    Assert-That ($V -eq 'OU=PAWs,DC=enclave2,DC=example') 'OU in its domain accepted' $V
    $V = Resolve-WdacTargetOU @{ TargetOU = 'OU=PAWs, DC=Enclave2, DC=Example' } $Dom2
    Assert-That ($V -eq 'OU=PAWs, DC=Enclave2, DC=Example') 'OU in its domain accepted (case, spaces)' $V
    foreach ($Bad in 'OU=PAWs,DC=enclave3,DC=mil', 'OU=PAWs,DC=xenclave2,DC=example', 'DC=enclave2,DC=example') {
        $Msg = try { [void](Resolve-WdacTargetOU @{ TargetOU = $Bad } $Dom2); '(accepted)' } catch { $_.Exception.Message }
        Assert-That ($Msg -like 'STOP: target OU*is not in domain enclave2.example*') 'OU outside the domain refused' "$Bad -> $Msg"
    }
    # GPO names: a set name wins, an empty one is named after the target OU (escaped characters unescaped), a clash stops
    $C = @{ AuditGpoName = ''; EnforceGpoName = ''; GpoNameFrom = @{} }; Resolve-WdacGpoNames $C 'OU=Ops\, Tier0,OU=PAWs,DC=enclave2,DC=example'
    Assert-That ($C.AuditGpoName -eq 'Ops, Tier0 - AppControl Audit' -and $C.EnforceGpoName -eq 'Ops, Tier0 - AppControl Enforce' -and $C.GpoNameFrom.AuditGpoName -eq "the name of OU 'Ops, Tier0'") 'GPO names derived from the OU' (Format-WdacGpoNames $C)
    $C = @{ AuditGpoName = 'Set Audit'; EnforceGpoName = ''; GpoNameFrom = @{ AuditGpoName = 'GPO-Settings.psd1' } }; Resolve-WdacGpoNames $C 'OU=PAWs,DC=enclave2,DC=example'
    Assert-That ($C.AuditGpoName -eq 'Set Audit' -and $C.EnforceGpoName -eq 'PAWs - AppControl Enforce') 'GPO name set in the settings wins' (Format-WdacGpoNames $C)
    $Msg = try { Resolve-WdacGpoNames @{ AuditGpoName = 'PAWs - AppControl Enforce'; EnforceGpoName = '' } 'OU=PAWs,DC=enclave2,DC=example'; '(accepted)' } catch { $_.Exception.Message }
    Assert-That ($Msg -like 'STOP: AuditGpoName and EnforceGpoName are both*') 'GPO name clash refused' $Msg
    # AD and SYSVOL paths of a GPO come from the domain passed in, not from this computer's domain
    $P = Get-WdacGpoPaths '11111111-2222-3333-4444-555555555555' $Dom2
    Assert-That ($P.SysvolDomain -eq '\\enclave2.example\SysVol\enclave2.example\Policies\{11111111-2222-3333-4444-555555555555}' -and $P.SysvolPdc -like '\\dc01.enclave2.example\SYSVOL\enclave2.example\Policies\*' -and $P.AdPath -like '*,CN=Policies,CN=System,DC=enclave2,DC=example') 'GPO paths follow the domain' "$($P.SysvolDomain) | $($P.AdPath)"
    # Portability gate: a FilePath rule in a named user profile must FAIL; a hash rule that only names one in its text is a WARN
    $NegRule = Join-Path $WorkRoot 'negative-user-profile-rule.xml'
    $NegText = Join-Path $WorkRoot 'negative-user-profile-text.xml'
    New-WdacTestXml $KitAudit $NegRule '%OSDRIVE%\Users\testuser.TESTDOM\AppData\Local\Tool\*' 'portability test rule'
    New-WdacTestXml $KitAudit $NegText '' 'C:\Users\testuser.TESTDOM\Downloads\tool.exe Hash Sha256'
    $F1 = Get-WdacPortabilityFindings $NegRule
    Assert-That (@($F1 | Where-Object { $_.Status -eq 'FAIL' -and $_.Detail -match 'ID_ALLOW_PORTABILITY_TEST' -and $_.Detail -match "'testuser\.TESTDOM'" -and $_.Detail -match 'Remove-CIPolicyRule' }).Count -eq 1) 'Gate: FilePath rule in a user profile = FAIL' ((@($F1) | ForEach-Object { "[$($_.Status)] $($_.Check)" }) -join '; ')
    $F2 = Get-WdacPortabilityFindings $NegText
    Assert-That (@($F2 | Where-Object { $_.Status -eq 'WARN' }).Count -eq 1 -and @($F2 | Where-Object { $_.Status -eq 'FAIL' }).Count -eq 0) 'Gate: user profile in rule text only = WARN' ((@($F2) | ForEach-Object { "[$($_.Status)] $($_.Check)" }) -join '; ')
    # FilePath folder check on three rule paths: Program Files (admin-only), the work folder (user-writable), a missing folder
    $Folders = @(& $WdacFilePathFolderCheck @('%OSDRIVE%\Program Files\*', (Join-Path $WorkRoot '*'), (Join-Path $WorkRoot 'missing\tool.exe')))
    $PF = $Folders | Where-Object { $_.Folder -eq (Join-Path $env:SystemDrive 'Program Files') }
    Assert-That ($PF -and $PF.Exists -and @($PF.Writers).Count -eq 0) 'Folder check: %OSDRIVE%\Program Files admin-only' "$($PF.Folder) writers: $(if (@($PF.Writers).Count) { @($PF.Writers) -join '; ' } else { '(none)' })"
    $WR = $Folders | Where-Object { $_.Folder -eq $WorkRoot }
    Assert-That ($WR -and $WR.Exists -and @($WR.Writers).Count -gt 0) 'Folder check: user-writable folder reported' "$($WR.Folder) writers: $(@($WR.Writers) -join '; ')"
    $MS = $Folders | Where-Object { $_.Folder -eq (Join-Path $WorkRoot 'missing') }
    Assert-That ($MS -and -not $MS.Exists) 'Folder check: missing folder reported' "$($MS.Folder) exists=$($MS.Exists)"
    # The same user-writable folder means opposite things with and without option 18
    $On = New-WdacResults; Add-WdacFolderCheckResults $On @($WR) 'T'
    $Off = New-WdacResults; Add-WdacFolderCheckResults $Off @($WR) 'T' -ProtectionOff
    $RowOn = $On | Where-Object { $_.Check -eq 'T FilePath folder' } | Select-Object -First 1; $RowOff = $Off | Where-Object { $_.Check -eq 'T FilePath folder' } | Select-Object -First 1
    Assert-That ($RowOn.Status -eq 'WARN' -and $RowOn.Detail -match 'ignores the rule' -and $RowOff.Status -eq 'WARN' -and $RowOff.Detail -match 'IS honored' -and $RowOff.Detail -match [regex]::Escape($WdacOption18)) 'Folder check wording follows option 18' "without 18: ...$($RowOn.Detail.Substring([math]::Max(0, $RowOn.Detail.IndexOf(' - ')))) | with 18: ...$($RowOff.Detail.Substring([math]::Max(0, $RowOff.Detail.IndexOf(' and '))))"
    # Helpers that return one array object: comparing a policy with itself gives an EMPTY list (not a 1-item array)
    $Same = Get-WdacMissingRules $KitAudit $KitAudit
    Assert-That ($Same.Count -eq 0 -and @($Same | Where-Object { $_ }).Count -eq 0) 'Rule comparison of identical policies' "$($Same.Count) difference(s)"

    # ------------------------------------------------------------ 3. two simulated enclaves
    # Snapshot the REAL state first: this computer's OU and domain are read before any stand-in exists
    $Settings = Import-PowerShellDataFile -LiteralPath (Join-Path $ScriptsPath 'GPO-Settings.psd1')
    $RealOU = Get-WdacComputerOU
    $BuildDomain = Get-WdacDomainInfo   # the real domain of this computer, read before the stand-ins exist
    $RealBefore = Get-WdacRealState $RealOU
    Add-TestResult 'OK' 'Real state snapshot (before)' "$($RealBefore.Count) lines: GPOs of the domain, links on $RealOU, App Control policies on $env:COMPUTERNAME"

    # Stand-ins. State lives in $Global:WdacSim (a stand-in called from a script resolves $script: to that script's scope).
    # They are global: functions so the step scripts, run in their own script scope, find them; a function is found before
    # a module cmdlet of the same name. AD reads first: domain, domain controller, OU, computer, GPO object in AD.
    function global:Get-ADDomain { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Server, $Current) $D = $Global:WdacSim.Domain; [pscustomobject]@{ DNSRoot = $D.DnsRoot; DistinguishedName = $D.DN; PDCEmulator = $D.PDC; NetBIOSName = $D.NetBIOS } }
    function global:Get-ADDomainController { [CmdletBinding()] param($Filter, $Server) [pscustomobject]@{ HostName = $Global:WdacSim.Domain.PDC; OperatingSystem = 'Windows Server 2025 Datacenter (simulated)' } }
    function global:Get-ADOrganizationalUnit {
        [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Server)
        if ($Global:WdacSim.OUs -notcontains "$Identity") { throw "Cannot find an object with identity: '$Identity' under: '$($Global:WdacSim.Domain.DN)'." }
        [pscustomobject]@{ Name = ("$Identity" -replace '^OU=((?:\\,|[^,])+),.*$', '$1'); DistinguishedName = "$Identity" }
    }
    function global:Get-ADComputer {
        [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $SearchBase, $Filter, $Properties, $Server)
        # -Identity: this computer's account, which sits in $Global:WdacSim.ComputerOU of the simulated domain
        if ($Identity) { if ("$Identity" -ne $env:COMPUTERNAME) { throw "Cannot find an object with identity: '$Identity' under: '$($Global:WdacSim.Domain.DN)'." }; return [pscustomobject]@{ Name = "$Identity"; DistinguishedName = "CN=$Identity,$($Global:WdacSim.ComputerOU)" } }
        foreach ($N in 'PAW01', 'PAW02') { [pscustomobject]@{ Name = "$($Global:WdacSim.Key.ToUpper())-$N"; OperatingSystem = 'Windows 11 Enterprise'; OperatingSystemVersion = '10.0 (28000)'; DistinguishedName = "CN=$N,$SearchBase" } }
    }
    function global:Get-ADObject {
        [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Properties, $Server)
        $O = $Global:WdacSim.Ad["$Identity"]
        if (-not $O) { throw "Cannot find an object with identity: '$Identity' (simulated domain)." }
        [pscustomobject]@{ DistinguishedName = "$Identity"; versionNumber = $O.versionNumber; gPCMachineExtensionNames = $O.gPCMachineExtensionNames }
    }
    # AD and GPO changes update the in-memory domain and are logged in $Global:WdacSim.Calls, which the refusal checks count
    function global:Set-ADObject {
        [CmdletBinding()] param([Parameter(Position = 0)]$Identity, [hashtable]$Replace, $Server)
        $O = $Global:WdacSim.Ad["$Identity"]
        if (-not $O) { throw "Cannot find an object with identity: '$Identity' (simulated domain)." }
        foreach ($K in @($Replace.Keys)) { $O[$K] = $Replace[$K] }
        $Global:WdacSim.Calls.Add("Set-ADObject $Identity $(@($Replace.Keys) -join ',')")
    }
    # Get-GPO reports the AD version and the SYSVOL version from the simulated GPT.INI, as the real cmdlet does
    function global:Get-GPO {
        [CmdletBinding()] param([Parameter(Position = 0)][string]$Name, $Server, [switch]$All, $Domain, $Guid)
        $G = $Global:WdacSim.Gpos[$Name]
        if (-not $G) { Write-Error "GPO '$Name' was not found in the simulated domain $($Global:WdacSim.Domain.DnsRoot)."; return }
        $Ini = Join-Path $Global:WdacSim.SysvolPolicies ('{' + $G.Id.ToString().ToUpper() + '}\GPT.INI')
        $SysV = 0
        if (Test-Path -LiteralPath $Ini) { foreach ($L in Get-Content -LiteralPath $Ini) { if ($L -match '^Version=(\d+)') { $SysV = [int]$Matches[1] } } }
        $G.Computer = [pscustomobject]@{ DSVersion = [int]$Global:WdacSim.Ad[$G.AdPath].versionNumber; SysvolVersion = $SysV }
        return $G
    }
    # New-GPO creates the AD entry (version 0) and the GPO folder with GPT.INI in the simulated SYSVOL
    function global:New-GPO {
        [CmdletBinding()] param([Parameter(Position = 0)][string]$Name, $Server, [string]$Comment)
        $Id = [guid]::NewGuid(); $IdText = '{' + $Id.ToString().ToUpper() + '}'
        $G = [pscustomobject]@{ DisplayName = $Name; Id = $Id; GpoStatus = 'AllSettingsEnabled'; ModificationTime = (Get-Date); WmiFilter = $null; Description = $Comment; Computer = $null; AdPath = "CN=$IdText,CN=Policies,CN=System,$($Global:WdacSim.Domain.DN)" }
        $Global:WdacSim.Gpos[$Name] = $G
        $Global:WdacSim.Ad[$G.AdPath] = @{ versionNumber = 0; gPCMachineExtensionNames = '' }
        $Dir = Join-Path $Global:WdacSim.SysvolPolicies $IdText
        New-Item -Path (Join-Path $Dir 'Machine') -ItemType Directory -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $Dir 'GPT.INI'), "[General]`r`nVersion=0`r`n", [Text.Encoding]::ASCII)
        $Global:WdacSim.Calls.Add("New-GPO '$Name' $IdText")
        return $G
    }
    # Registry values, permissions and OU links of the simulated GPOs
    function global:Set-GPRegistryValue { [CmdletBinding()] param([string]$Name, $Server, [string]$Key, [string]$ValueName, $Type, $Value) $Global:WdacSim.Registry["$Name|$Key|$ValueName"] = $Value; $Global:WdacSim.Calls.Add("Set-GPRegistryValue '$Name' $ValueName=$Value") }
    function global:Get-GPRegistryValue {
        [CmdletBinding()] param([string]$Name, $Server, [string]$Key, [string]$ValueName)
        $K = "$Name|$Key|$ValueName"
        if (-not $Global:WdacSim.Registry.ContainsKey($K)) { throw "$ValueName is not set in '$Name' (simulated domain)." }
        [pscustomobject]@{ Value = $Global:WdacSim.Registry[$K] }
    }
    function global:Get-GPPermission { [CmdletBinding()] param([string]$Name, [switch]$All, $Server) [pscustomobject]@{ Permission = 'GpoApply'; Trustee = [pscustomobject]@{ Name = 'Authenticated Users' } } }
    function global:Get-GPInheritance { [CmdletBinding()] param([Parameter(Position = 0)]$Target, $Server) [pscustomobject]@{ Path = "$Target"; GpoLinks = @($Global:WdacSim.Links | Where-Object { $_.Target -eq "$Target" }) } }
    function global:New-GPLink {
        [CmdletBinding()] param([string]$Name, $Target, $LinkEnabled, $Server)
        if ($Global:WdacSim.OUs -notcontains "$Target") { throw "OU '$Target' does not exist in the simulated domain." }
        $Global:WdacSim.Links.Add([pscustomobject]@{ DisplayName = $Name; Target = "$Target"; Enabled = ("$LinkEnabled" -eq 'Yes'); Enforced = $false; Order = $Global:WdacSim.Links.Count + 1 })
        $Global:WdacSim.Calls.Add("New-GPLink '$Name' -> $Target enabled=$LinkEnabled")
    }
    function global:Set-GPLink {
        [CmdletBinding()] param([string]$Name, $Target, $LinkEnabled, $Server)
        $L = @($Global:WdacSim.Links | Where-Object { $_.DisplayName -eq $Name -and $_.Target -eq "$Target" })
        if (-not $L) { throw "'$Name' is not linked to '$Target' (simulated domain)." }
        $L[0].Enabled = ("$LinkEnabled" -eq 'Yes')
        $Global:WdacSim.Calls.Add("Set-GPLink '$Name' -> $Target enabled=$LinkEnabled")
    }
    # Never called by steps 0 - 5; a call would be a regression, so it fails loudly instead of reaching the real domain
    function global:New-ADObject { throw 'New-ADObject is not expected in this flow (simulated domain).' }
    function global:Remove-ADObject { throw 'Remove-ADObject is not expected in this flow (simulated domain).' }
    function global:Remove-GPO { throw 'Remove-GPO is not expected in this flow (simulated domain).' }
    function global:Set-GPPermission { throw 'Set-GPPermission is not expected in this flow (simulated domain).' }
    function global:Remove-GPLink { throw 'Remove-GPLink is not expected in this flow (simulated domain).' }
    function global:Invoke-GPUpdate { throw 'Invoke-GPUpdate is not expected in this flow (simulated domain).' }
    # Win32_ComputerSystem says this computer is a member of the simulated domain; other classes go to the real (read-only) query
    function global:Get-CimInstance {
        [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName, [string]$Namespace = 'root\cimv2', $ComputerName)
        if ($ClassName -eq 'Win32_ComputerSystem') { return [pscustomobject]@{ Name = $env:COMPUTERNAME; PartOfDomain = $true; Domain = $Global:WdacSim.Domain.DnsRoot } }
        CimCmdlets\Get-CimInstance -ClassName $ClassName -Namespace $Namespace
    }
    # Every Y/N prompt is answered N, so a step that asks for confirmation never waits and never proceeds
    function global:Read-Host { [CmdletBinding()] param([Parameter(Position = 0)]$Prompt) 'n' }
    # Guard: each guarded name must resolve to a function outside any module (the stand-in above), not to an alias, a
    # cmdlet or a module function. Otherwise STOP before any step runs.
    foreach ($N in $Guarded) {
        $C = Get-Command -Name $N -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $C -or $C.CommandType -ne 'Function' -or $C.Module) { throw "STOP: $N resolves to $($C.CommandType) $($C.Source), not to the test stand-in - refusing to run the GPO scripts. Nothing was changed." }
    }
    Add-TestResult 'OK' 'Stand-ins in place' "$($Guarded.Count) AD / Group Policy / identity commands resolve to in-memory stand-ins"

    # The same GPO name for Audit and Enforce stops every step before it creates a folder, a log or anything else
    # (a copy of the scripts whose settings name both GPOs 'Same Name'; its GpoRoot must still not exist afterwards)
    $Blank = Join-Path $WorkRoot 'scripts-same-gpo-names'; $BlankGpoRoot = Join-Path $WorkRoot 'same-gpo-root'
    New-Item -Path $Blank -ItemType Directory -Force | Out-Null
    Get-ChildItem -LiteralPath $ScriptsPath -File | Copy-Item -Destination $Blank -Force
    @('@{', "    TargetOU = ''", "    AuditGpoName = 'Same Name'", "    EnforceGpoName = 'Same Name'", "    PolicyNamePrefix = 'PAW-WDAC-GPO'", "    WdacRoot = '$(Join-Path $WorkRoot 'same-wdac')'", "    GpoRoot = '$BlankGpoRoot'", '}') | Set-Content -LiteralPath (Join-Path $Blank 'GPO-Settings.psd1') -Encoding ASCII
    foreach ($Step in '0_GPO_pre-flight.ps1', '1_GPO_build_packages.ps1', '2_GPO_create_gpos.ps1') {
        $StepArgs = if ($Step -eq '0_GPO_pre-flight.ps1') { @{} } else { @{ Mode = 'Audit' } }
        $Msg = try { & (Join-Path $Blank $Step) @StepArgs *>&1 | Out-Null; '(did not stop)' } catch { $_.Exception.Message }
        Assert-That ($Msg -like 'STOP: AuditGpoName and EnforceGpoName are both*' -and -not (Test-Path -LiteralPath $BlankGpoRoot)) "Same GPO names: $Step stops" "$Msg | nothing created: $(-not (Test-Path -LiteralPath $BlankGpoRoot))"
    }

    # enclave2: TargetOU and GPO names empty - the OU is this computer's, the GPOs are named after it. enclave3: TargetOU and GPO
    # names set in the settings file while this computer's account sits in ANOTHER OU - the settings win.
    $Enclaves = @(
        [pscustomobject]@{ Key = 'enclave2'; DnsRoot = 'enclave2.example'; NetBIOS = 'ENCLAVE2'; DN = 'DC=enclave2,DC=example'; OU = 'OU=PAW Workstations,DC=enclave2,DC=example'
                           SettingsOU = ''; ComputerOU = 'OU=PAW Workstations,DC=enclave2,DC=example'; From = 'auto-detected: OU of this computer'
                           SettingsGpo = @{ Audit = ''; Enforce = '' }; Gpo = @{ Audit = 'PAW Workstations - AppControl Audit'; Enforce = 'PAW Workstations - AppControl Enforce' }; GpoFrom = "the name of OU 'PAW Workstations'" },
        [pscustomobject]@{ Key = 'enclave3'; DnsRoot = 'ops.enclave3.mil'; NetBIOS = 'ENC3OPS'; DN = 'DC=ops,DC=enclave3,DC=mil'; OU = 'OU=Tier0,OU=PAWs,OU=Admin,DC=ops,DC=enclave3,DC=mil'
                           SettingsOU = 'OU=Tier0,OU=PAWs,OU=Admin,DC=ops,DC=enclave3,DC=mil'; ComputerOU = 'OU=Build Servers,DC=ops,DC=enclave3,DC=mil'; From = 'TargetOU in GPO-Settings.psd1'
                           SettingsGpo = @{ Audit = 'ENC3 PAW - AppControl Audit'; Enforce = 'ENC3 PAW - AppControl Enforce' }; Gpo = @{ Audit = 'ENC3 PAW - AppControl Audit'; Enforce = 'ENC3 PAW - AppControl Enforce' }; GpoFrom = 'GPO-Settings.psd1' }
    )
    # $Q writes a value as a single-quoted PowerShell string for the generated settings file; $Built keeps each enclave's packages
    $Q = { param($Value) "'" + ("$Value" -replace "'", "''") + "'" }
    $Built = @{}
    $Operator = [Security.Principal.WindowsIdentity]::GetCurrent().Name   # not $Me: variable names ignore case and $ME is the Enforce manifest
    # What step 2 published for one mode: startup script + task, OU link, payload hashes, and only this domain's names
    $CheckPublished = {
        param($E, [string]$Mode, [string]$WantSourceHash, $Other)
        $K = $E.Key; $Name = $E.Gpo[$Mode]
        $G = $Global:WdacSim.Gpos[$Name]
        if (-not $G) { Assert-That $false "$K step 2 $Mode GPO" "'$Name' was not created"; return }
        $Id = '{' + $G.Id.ToString().ToUpper() + '}'
        $Dir = Join-Path $Global:WdacSim.SysvolPolicies $Id
        # The startup script and the scheduled task must both start Deploy-WDACPolicy.ps1 from THIS domain's SYSVOL path
        $Unc = "\\$($E.DnsRoot)\SysVol\$($E.DnsRoot)\Policies\$Id\Machine\Scripts\Startup\WDAC\Deploy-WDACPolicy.ps1"
        $Ini = [IO.File]::ReadAllText((Join-Path $Dir 'Machine\Scripts\scripts.ini'))
        $T = New-Object System.Xml.XmlDocument; $T.Load((Join-Path $Dir 'Machine\Preferences\ScheduledTasks\ScheduledTasks.xml'))
        $Task = $T.ScheduledTasks.TaskV2.Properties.Task
        $Want = "-File `"$Unc`" -Mode $Mode -NoConfirm"
        Assert-That ($Ini.Contains($Want) -and "$($Task.Actions.Exec.Arguments)".Contains($Want)) "$K step 2 $Mode startup script + task" $Unc
        $L = @($Global:WdacSim.Links | Where-Object { $_.DisplayName -eq $Name })
        Assert-That ($L.Count -eq 1 -and $L[0].Target -eq $E.OU) "$K step 2 $Mode link" "'$Name' -> $($L[0].Target) enabled=$($L[0].Enabled)"
        # Payload: each .cip matches its manifest hash, the manifest names this mode and the expected source XML hash,
        # and asks for a CodeIntegrity log of at least 20 MB
        $PM = Read-WdacManifest (Join-Path $Dir 'Machine\Scripts\Startup\WDAC')
        $HashOk = @($PM.Policies | Where-Object { (Get-FileHash -LiteralPath (Join-Path $Dir "Machine\Scripts\Startup\WDAC\$($_.File)") -Algorithm SHA256).Hash -ne $_.Sha256 }).Count -eq 0
        Assert-That ($HashOk -and $PM.SourceXmlSha256 -eq $WantSourceHash -and $PM.Mode -eq $Mode -and [int]$PM.CILogSizeMB -ge 20) "$K step 2 $Mode payload" "manifest $Mode, hashes match, source SHA-256 $($PM.SourceXmlSha256), CILogSizeMB $($PM.CILogSizeMB)"
        # What the endpoints of THIS domain read: only this domain's names - nothing from the real domain this test runs in, the
        # operator's profile, or the other enclave. BuiltBy / BuiltOn / SourceXml / PolicyXml and the task Author record the
        # operator and the build paths on the reference device - expected, not a dependency.
        $Json = $PM | Select-Object -Property * -ExcludeProperty BuiltBy, BuiltOn, SourceXml, PolicyXml | ConvertTo-Json -Depth 6
        $Cips = (@($PM.Policies) | ForEach-Object { $B = [IO.File]::ReadAllBytes((Join-Path $Dir "Machine\Scripts\Startup\WDAC\$($_.File)")); [Text.Encoding]::Unicode.GetString($B) + [Text.Encoding]::ASCII.GetString($B) }) -join ''
        $Text = $Ini + "$($Task.Actions.Exec.Arguments)" + "$($Task.RegistrationInfo.Description)" + $Json + $Cips
        $Names = @([regex]::Escape($BuildDomain.DnsRoot), ('(?<![A-Za-z0-9])' + [regex]::Escape($BuildDomain.NetBIOS) + '(?![A-Za-z0-9])'), [regex]::Escape("\Users\$env:USERNAME"), [regex]::Escape($Other.DnsRoot), [regex]::Escape($Other.DN))
        $Leak = @($Names | Where-Object { $Text -match "(?i)$_" })
        Assert-That ($Leak.Count -eq 0) "$K step 2 $Mode only this domain's names" $(if ($Leak) { "found: $($Leak -join ', ')" } else { "SYSVOL payload, startup script, task and .cip name $($E.DnsRoot) only - not $($BuildDomain.DnsRoot), its NetBIOS name, the operator's profile or $($Other.DnsRoot)" })
        Assert-That ($PM.BuiltBy -eq $Operator -and $Task.RegistrationInfo.Author -eq $Operator) "$K step 2 $Mode operator recorded" "BuiltBy / task Author = $Operator (whoever runs the build in that enclave)"
    }
    foreach ($E in $Enclaves) {
        $K = $E.Key
        $Other = $Enclaves | Where-Object { $_.Key -ne $K } | Select-Object -First 1
        # Per enclave: a kit copy (WDAC\Source), a script copy and a settings file whose WdacRoot / GpoRoot are under
        # <WorkRoot>\<enclave>, so packages, harvest files and step logs land there
        $Root = Join-Path $WorkRoot $K
        $Src = Join-Path $Root 'WDAC\Source'; $GpoRoot = Join-Path $Root 'GPO'; $Scr = Join-Path $Root 'scripts'
        New-Item -Path $Src, $GpoRoot, $Scr -ItemType Directory -Force | Out-Null
        foreach ($F in $KitFiles + 'SHA256SUMS.txt') { Copy-Item -LiteralPath (Join-Path $KitPath $F) -Destination $Src -Force }
        Get-ChildItem -LiteralPath $ScriptsPath -File | Copy-Item -Destination $Scr -Force
        @(
            '@{'
            "    TargetOU          = $(& $Q $E.SettingsOU)"
            "    AuditGpoName      = $(& $Q $E.SettingsGpo.Audit)"
            "    EnforceGpoName    = $(& $Q $E.SettingsGpo.Enforce)"
            "    PolicyNamePrefix  = $(& $Q $Settings['PolicyNamePrefix'])"
            "    TaskIntervalHours = $([int]$Settings['TaskIntervalHours'])"
            "    WdacRoot          = $(& $Q (Join-Path $Root 'WDAC'))"
            "    GpoRoot           = $(& $Q $GpoRoot)"
            '}'
        ) | Set-Content -LiteralPath (Join-Path $Scr 'GPO-Settings.psd1') -Encoding ASCII
        # Simulated SYSVOL: \\localhost\<drive>$\...\<enclave>\dc\SYSVOL\<domain>\Policies. The PDC name is that share path
        # without its leading \\, so the steps' \\<PDC>\SYSVOL\<domain>\Policies\{GPO} paths land in this folder.
        $Policies = Join-Path $Share "$K\dc\SYSVOL\$($E.DnsRoot)\Policies"
        New-Item -Path $Policies -ItemType Directory -Force | Out-Null
        # A fresh simulated domain: existing OUs, GPOs, AD objects, GPO registry values, links and the log of change calls
        $Global:WdacSim = @{
            Key = $K; OUs = @($E.OU, $E.ComputerOU | Select-Object -Unique); ComputerOU = $E.ComputerOU; SysvolPolicies = $Policies; GpoRoot = $GpoRoot
            Domain = [pscustomobject]@{ DnsRoot = $E.DnsRoot; DN = $E.DN; NetBIOS = $E.NetBIOS; PDC = (Join-Path $Share "$K\dc").Substring(2) }
            Gpos = @{}; Ad = @{}; Registry = @{}
            Links = New-Object System.Collections.Generic.List[object]; Calls = New-Object System.Collections.Generic.List[string]
        }
        Add-TestResult 'OK' "$K setup" "domain $($E.DnsRoot) ($($E.NetBIOS)), target OU $($E.OU), settings TargetOU '$($E.SettingsOU)' and GPO names '$($E.SettingsGpo.Audit)' / '$($E.SettingsGpo.Enforce)', this computer's account in $($E.ComputerOU), kit copied to $Src"

        # step 0: pre-flight in this domain, then with the OTHER enclave's OU
        $S0 = Invoke-WdacStep (Join-Path $Scr '0_GPO_pre-flight.ps1')
        Assert-That ($S0.ExitCode -eq 0 -and -not (Format-Fails $S0)) "$K step 0 pre-flight" "exit $($S0.ExitCode); $(@($S0.Rows).Count) rows, $(@($S0.Rows | Where-Object { $_.Status -eq 'WARN' }).Count) WARN$(if (Format-Fails $S0) { '; FAIL: ' + (Format-Fails $S0) })"
        # The rows of step 0 must name the simulated domain, the expected OU and GPO names and where each came from
        $Row = $S0.Rows | Where-Object { $_.Check -eq 'Domain' } | Select-Object -First 1
        Assert-That ("$($Row.Detail)" -like "$($E.DnsRoot) ($($E.NetBIOS))*") "$K step 0 domain read from AD" "$($Row.Detail)"
        $Row = $S0.Rows | Where-Object { $_.Check -eq 'Target OU' } | Select-Object -First 1
        Assert-That ($Row.Status -eq 'OK' -and "$($Row.Detail)" -like "* - $($E.OU) (from $($E.From)*") "$K step 0 target OU ($($E.From))" "$($Row.Detail)"
        $Row = $S0.Rows | Where-Object { $_.Check -eq 'GPO names' } | Select-Object -First 1
        Assert-That ($Row.Status -eq 'OK' -and "$($Row.Detail)" -eq "'$($E.Gpo.Audit)' / '$($E.Gpo.Enforce)' (from $($E.GpoFrom))") "$K step 0 GPO names ($($E.GpoFrom))" "$($Row.Detail)"
        $Row = $S0.Rows | Where-Object { $_.Check -eq 'Base-Audit.xml portability' } | Select-Object -First 1
        Assert-That ($Row.Status -eq 'OK') "$K step 0 portability gate" "$($Row.Detail)"
        $Row = $S0.Rows | Where-Object { $_.Check -eq 'Kit baseline' } | Select-Object -First 1
        Assert-That ($Row.Status -eq 'OK') "$K step 0 kit hash" "$($Row.Detail)"
        # The FilePath folder summary must say 'option 18 present' exactly when the kit carries option 18
        $Row = $S0.Rows | Where-Object { $_.Check -eq 'This device FilePath folders' } | Select-Object -First 1
        $Want18 = Test-WdacFilePathProtectionOff $KitOptions
        Assert-That ([bool]$Row -and (("$($Row.Detail)" -match 'option 18 present') -eq $Want18)) "$K step 0 FilePath folder check ran" "[$($Row.Status)] $($Row.Detail)"
        if ($K -eq $Enclaves[0].Key) { foreach ($W in @($S0.Rows | Where-Object { $_.Status -eq 'WARN' })) { Add-TestResult 'INFO' "$K step 0 warning" "$($W.Check): $($W.Detail)" } }
        # -TargetOU of the other enclave: step 0 must FAIL that row and exit 1
        $SN = Invoke-WdacStep (Join-Path $Scr '0_GPO_pre-flight.ps1') @{ TargetOU = $Other.OU }
        $Row = $SN.Rows | Where-Object { $_.Check -eq 'Target OU' } | Select-Object -First 1
        Assert-That ($SN.ExitCode -eq 1 -and $Row.Status -eq 'FAIL' -and "$($Row.Detail)" -like '*is not in domain*') "$K step 0 refuses the OU of $($Other.Key)" "exit $($SN.ExitCode): $($Row.Detail)"
        # -TargetOU typed without quotes reaches the script split at its commas; a container cannot hold GPO links
        $SU = Invoke-WdacStep (Join-Path $Scr '0_GPO_pre-flight.ps1') @{ TargetOU = [string[]]@($E.OU -split ',') }
        $Row = $SU.Rows | Where-Object { $_.Check -eq 'Target OU' } | Select-Object -First 1
        Assert-That ($Row.Status -eq 'OK' -and "$($Row.Detail)" -like "* - $($E.OU) (from -TargetOU parameter)") "$K step 0 -TargetOU without quotes" "$(@($E.OU -split ',').Count) pieces -> $($Row.Detail)"
        $SC = Invoke-WdacStep (Join-Path $Scr '0_GPO_pre-flight.ps1') @{ TargetOU = "CN=Computers,$($E.DN)" }
        $Row = $SC.Rows | Where-Object { $_.Check -eq 'Target OU' } | Select-Object -First 1
        Assert-That ($SC.ExitCode -eq 1 -and $Row.Status -eq 'FAIL' -and "$($Row.Detail)" -like '*is not an organizational unit*') "$K step 0 refuses a container" "exit $($SC.ExitCode): $($Row.Detail)"

        # step 1 -Mode Audit: build from the kit (its options, option 18 included, are kept), then refuse a user-profile rule
        $S1 = Invoke-WdacStep (Join-Path $Scr '1_GPO_build_packages.ps1') @{ Mode = 'Audit' }
        Assert-That ($S1.ExitCode -eq 0 -and -not (Format-Fails $S1)) "$K step 1 Audit build" "exit $($S1.ExitCode)$(if (Format-Fails $S1) { '; FAIL: ' + (Format-Fails $S1) })"
        # latest-<Mode>.txt points at the newest package folder; its manifest must name the kit (SHA-256) as the source,
        # carry exactly the kit's options and record the kit's FilePath rules
        $PtrA = Join-Path $GpoRoot 'Packages\latest-Audit.txt'; $PtrE = Join-Path $GpoRoot 'Packages\latest-Enforce.txt'
        $PkgA = (Get-Content -LiteralPath $PtrA -Raw).Trim()
        $MA = Read-WdacManifest (Join-Path $PkgA 'Audit')
        $VA = ($MA.Policies | Where-Object { $_.Type -eq 'Base' } | Select-Object -First 1).Version
        Assert-That ($MA.Mode -eq 'Audit' -and $MA.SourceXmlSha256 -eq $KitAuditHash -and $MA.PolicyIdLabel -eq "GPO-AUDIT-$VA" -and (Test-Path -LiteralPath $MA.PolicyXml)) "$K step 1 Audit package from the kit" "v$VA, label $($MA.PolicyIdLabel), source SHA-256 $($MA.SourceXmlSha256), PolicyXml kept"
        $PkgOptions = Get-WdacPolicyOptions $MA.PolicyXml
        $Lost = @($KitOptions | Where-Object { $PkgOptions -notcontains $_ }); $Extra = @($PkgOptions | Where-Object { $KitOptions -notcontains $_ })
        Assert-That ($Lost.Count -eq 0 -and $Extra.Count -eq 0 -and (@($MA.Options) -join '|') -eq ($PkgOptions -join '|')) "$K step 1 Audit options = kit options" "$($PkgOptions.Count) option(s); lost: $(if ($Lost) { $Lost -join ', ' } else { '(none)' }); added: $(if ($Extra) { $Extra -join ', ' } else { '(none)' }); recorded in the manifest"
        $WantRules = (Get-WdacFilePathRules $KitAudit) -join '|'
        Assert-That ((@($MA.FilePathRules) -join '|') -eq $WantRules) "$K step 1 manifest FilePathRules" "$(@($MA.FilePathRules).Count) FilePath rule(s) recorded"
        # The negative policy (user-profile FilePath rule): exit 1, no new .cip, latest-Audit.txt unchanged
        $Before = @(Get-ChildItem -LiteralPath (Join-Path $GpoRoot 'Packages') -Directory | ForEach-Object { $_.Name })
        $SB = Invoke-WdacStep (Join-Path $Scr '1_GPO_build_packages.ps1') @{ Mode = 'Audit'; AuditXml = $NegRule }
        $New = @(Get-ChildItem -LiteralPath (Join-Path $GpoRoot 'Packages') -Directory | Where-Object { $Before -notcontains $_.Name })
        $NewCip = @($New | ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Recurse -Filter '*.cip' -File })
        $Gate = $SB.Rows | Where-Object { $_.Check -like '*user-profile rules' } | Select-Object -First 1
        $Latest = (Get-Content -LiteralPath $PtrA -Raw).Trim()
        Assert-That ($SB.ExitCode -eq 1 -and $Gate.Status -eq 'FAIL' -and $NewCip.Count -eq 0 -and $Latest -eq $PkgA) "$K step 1 refuses a user-profile rule" "exit $($SB.ExitCode), $($NewCip.Count) .cip compiled, latest-Audit.txt unchanged=$($Latest -eq $PkgA): $($Gate.Detail)"
        # Enforce before any Base-Enforce.xml exists: exit 1, no latest-Enforce.txt
        $SE0 = Invoke-WdacStep (Join-Path $Scr '1_GPO_build_packages.ps1') @{ Mode = 'Enforce' }
        Assert-That ($SE0.ExitCode -eq 1 -and -not (Test-Path -LiteralPath $PtrE)) "$K step 1 Enforce without Base-Enforce.xml stops" "exit $($SE0.ExitCode): $(Format-Fails $SE0)"

        # step 2 -Mode Audit: refused without confirmation (Read-Host answers N / non-interactive), then published with -NoConfirm
        $S2N = Invoke-WdacStep (Join-Path $Scr '2_GPO_create_gpos.ps1') @{ Mode = 'Audit' }
        Assert-That ($S2N.ExitCode -eq 1 -and $Global:WdacSim.Gpos.Count -eq 0 -and $Global:WdacSim.Links.Count -eq 0 -and $Global:WdacSim.Calls.Count -eq 0) "$K step 2 without confirmation changes nothing" "exit $($S2N.ExitCode), GPOs $($Global:WdacSim.Gpos.Count), links $($Global:WdacSim.Links.Count): $(Format-Fails $S2N)"
        $S2 = Invoke-WdacStep (Join-Path $Scr '2_GPO_create_gpos.ps1') @{ Mode = 'Audit'; NoConfirm = $true }
        Assert-That ($S2.ExitCode -eq 0 -and -not (Format-Fails $S2) -and -not $Global:WdacSim.Gpos[$E.Gpo.Enforce]) "$K step 2 Audit publish" "exit $($S2.ExitCode); $($Global:WdacSim.Calls.Count) simulated AD/GPO change(s); Enforce GPO created: $([bool]$Global:WdacSim.Gpos[$E.Gpo.Enforce])$(if (Format-Fails $S2) { '; FAIL: ' + (Format-Fails $S2) })"
        $Row = $S2.Rows | Where-Object { $_.Check -eq 'Inputs' } | Select-Object -First 1
        Assert-That ("$($Row.Detail)" -like "*| OU $($E.OU) ($($E.From)*" -and "$($Row.Detail)" -like "*| GPOs '$($E.Gpo.Audit)' / '$($E.Gpo.Enforce)' (from $($E.GpoFrom))") "$K step 2 target OU and GPO names" "$($Row.Detail)"
        & $CheckPublished $E 'Audit' $KitAuditHash $Other
        # A WDAC GPO that carries another policy GUID: step 2 refuses (devices would run both base policies), step 0 FAILs the row
        if ($K -eq $Enclaves[0].Key) {
            # Swap the GUID in the published Audit manifest for the next two step runs; the finally block restores its bytes
            $GA = $Global:WdacSim.Gpos[$E.Gpo.Audit]
            $ManFile = Join-Path $Global:WdacSim.SysvolPolicies ('{' + $GA.Id.ToString().ToUpper() + '}\Machine\Scripts\Startup\WDAC\manifest.json')
            $OrigBytes = [IO.File]::ReadAllBytes($ManFile)
            $OtherGuid = '{11111111-2222-3333-4444-555555555555}'
            [IO.File]::WriteAllText($ManFile, ([Text.Encoding]::UTF8.GetString($OrigBytes)).Replace($Guid, $OtherGuid), (New-Object Text.UTF8Encoding($false)))
            $CallsBefore = $Global:WdacSim.Calls.Count
            try {
                $S2G = Invoke-WdacStep (Join-Path $Scr '2_GPO_create_gpos.ps1') @{ Mode = 'Audit'; NoConfirm = $true }
                $S0G = Invoke-WdacStep (Join-Path $Scr '0_GPO_pre-flight.ps1')
            }
            finally { [IO.File]::WriteAllBytes($ManFile, $OrigBytes) }
            $Row0 = $S0G.Rows | Where-Object { $_.Check -eq 'Published Audit package' } | Select-Object -First 1
            Assert-That ($S2G.ExitCode -eq 1 -and (Format-Fails $S2G) -like '*two base policies intersect*' -and $Global:WdacSim.Calls.Count -eq $CallsBefore -and $Row0.Status -eq 'FAIL') "$K step 2 refuses a GPO with another policy GUID" "exit $($S2G.ExitCode), $($Global:WdacSim.Calls.Count - $CallsBefore) simulated change(s); step 0 row [$($Row0.Status)]"
        }

        # steps 4 and 3 for Audit: step 4 sees no active mode while the link is disabled, step 3 enables only the Audit link
        $S4 = Invoke-WdacStep (Join-Path $Scr '4_GPO_validate_gpos.ps1') @{ Mode = 'Audit' }
        $Row = $S4.Rows | Where-Object { $_.Check -eq 'Active mode for the OU' } | Select-Object -First 1
        Assert-That ($S4.ExitCode -eq 0 -and -not (Format-Fails $S4) -and $Row.Detail -eq 'None') "$K step 4 -Mode Audit (link disabled)" "exit $($S4.ExitCode), active mode $($Row.Detail)$(if (Format-Fails $S4) { '; FAIL: ' + (Format-Fails $S4) })"
        $S3 = Invoke-WdacStep (Join-Path $Scr '3_GPO_set_mode.ps1') @{ Mode = 'Audit'; NoConfirm = $true }
        $On = @($Global:WdacSim.Links | Where-Object { $_.Enabled } | ForEach-Object { $_.DisplayName })
        Assert-That ($S3.ExitCode -eq 0 -and $On.Count -eq 1 -and $On[0] -eq $E.Gpo.Audit) "$K step 3 mode Audit" "exit $($S3.ExitCode), enabled link: $($On -join ', ')$(if (Format-Fails $S3) { '; FAIL: ' + (Format-Fails $S3) })"
        $S4 = Invoke-WdacStep (Join-Path $Scr '4_GPO_validate_gpos.ps1') @{ Mode = 'Audit' }
        $Row = $S4.Rows | Where-Object { $_.Check -eq 'Active mode for the OU' } | Select-Object -First 1
        Assert-That ($S4.ExitCode -eq 0 -and -not (Format-Fails $S4) -and $Row.Detail -eq 'Audit') "$K step 4 -Mode Audit (Audit active)" "exit $($S4.ExitCode), active mode $($Row.Detail)$(if (Format-Fails $S4) { '; FAIL: ' + (Format-Fails $S4) })"

        # A second Audit build keeps the published rules and upgrades a legacy source without altering that source.
        $LegacyAudit = Join-Path $Root 'legacy-audit.xml'
        Copy-Item -LiteralPath $MA.PolicyXml -Destination $LegacyAudit
        Set-RuleOption -FilePath $LegacyAudit -Option 18 -Delete
        $LegacyHash = (Get-FileHash -LiteralPath $LegacyAudit -Algorithm SHA256).Hash
        $S1B = Invoke-WdacStep (Join-Path $Scr '1_GPO_build_packages.ps1') @{ Mode = 'Audit'; AuditXml = $LegacyAudit }
        $Row = $S1B.Rows | Where-Object { $_.Check -eq 'Rules of the published Audit' } | Select-Object -First 1
        Assert-That ($S1B.ExitCode -eq 0 -and $Row.Status -eq 'OK') "$K step 1 second Audit build keeps the published rules" "exit $($S1B.ExitCode): [$($Row.Status)] $($Row.Detail)"
        $NextAudit = Read-WdacManifest (Join-Path ((Get-Content -LiteralPath $PtrA -Raw).Trim()) 'Audit')
        Assert-That (((Get-WdacPolicyOptions $NextAudit.PolicyXml) -join '|') -eq ($KitOptions -join '|') -and
            (Test-WdacFilePathProtectionOff @($NextAudit.Options)) -and
            (Get-FileHash -LiteralPath $LegacyAudit -Algorithm SHA256).Hash -eq $LegacyHash) "$K step 1 defaults option 18 on in Audit" 'all other options unchanged; package XML and manifest match; legacy source untouched'

        # 5_1 on a device that does not run the published (simulated) Audit package: STOP, nothing written
        if ($K -eq $Enclaves[0].Key) {
            # 5_1 must leave WDAC\Source unchanged (name=SHA-256 of every file) and write no Harvest\latest.json
            $SrcState = { (Get-ChildItem -LiteralPath $Src -File | Sort-Object Name | ForEach-Object { "$($_.Name)=$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash)" }) -join ';' }
            $SrcBefore = & $SrcState
            $S51 = Invoke-WdacStep (Join-Path $Scr '5_1_GPO_harvest_audit_events.ps1') @{ NoConfirm = $true }
            $Stop = $S51.Rows | Where-Object { $_.Status -eq 'FAIL' } | Select-Object -First 1
            $Wrote = (& $SrcState) -ne $SrcBefore -or (Test-Path -LiteralPath (Join-Path $GpoRoot 'Harvest\latest.json'))
            Assert-That ($S51.ExitCode -eq 1 -and "$($Stop.Detail)" -like '*does not run the published Audit package*' -and -not $Wrote) "$K step 5_1 stops on a device without the package" "exit $($S51.ExitCode), Source or latest.json changed: $Wrote - $($Stop.Detail)"
        }

        # Enforce: the published Audit rules, with a legacy candidate missing option 18.
        $EnforceXml = Join-Path $Src 'Base-Enforce.xml'
        Copy-Item -LiteralPath $MA.PolicyXml -Destination $EnforceXml -Force
        Set-RuleOption -FilePath $EnforceXml -Option 3 -Delete
        Set-RuleOption -FilePath $EnforceXml -Option 18 -Delete
        $EnforceHash = (Get-FileHash -LiteralPath $EnforceXml -Algorithm SHA256).Hash
        # No harvest record yet: step 1 WARNs 'Audit before Enforce' and its Y/N prompt gets N (or cannot be shown): nothing built
        $SE1 = Invoke-WdacStep (Join-Path $Scr '1_GPO_build_packages.ps1') @{ Mode = 'Enforce' }
        $Warn = @($SE1.Rows | Where-Object { $_.Check -eq 'Audit before Enforce' -and $_.Status -eq 'WARN' })
        Assert-That ($SE1.ExitCode -eq 1 -and $Warn.Count -ge 1 -and -not (Test-Path -LiteralPath $PtrE)) "$K step 1 Enforce without a screening is refused" "exit $($SE1.ExitCode); $(if ($Warn) { $Warn[0].Detail })"
        # A clean harvest record of the published Audit version, as 5_1 writes it
        $HRoot = Join-Path $GpoRoot 'Harvest'; New-Item -Path $HRoot -ItemType Directory -Force | Out-Null
        [ordered]@{ Stamp = 'portability-test'; Result = 'Clean'; PolicyGuid = $Guid; AuditPackage = [ordered]@{ Gpo = $E.Gpo.Audit; Version = "$VA"; PolicyIdLabel = $MA.PolicyIdLabel; PolicyXml = $MA.PolicyXml }; Window = [ordered]@{ Since = 'LastBoot'; Start = (Get-Date).ToString('o') }; Outputs = [ordered]@{ EnforceSha256 = $EnforceHash } } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $HRoot 'latest.json') -Encoding UTF8
        $SE = Invoke-WdacStep (Join-Path $Scr '1_GPO_build_packages.ps1') @{ Mode = 'Enforce' }
        $Row = $SE.Rows | Where-Object { $_.Check -eq 'Audit before Enforce' } | Select-Object -First 1
        Assert-That ($SE.ExitCode -eq 0 -and -not (Format-Fails $SE) -and $Row.Status -eq 'OK' -and "$($Row.Detail)" -like '*identical to the published Audit*') "$K step 1 Enforce build (screened)" "exit $($SE.ExitCode): $($Row.Detail)$(if (Format-Fails $SE) { '; FAIL: ' + (Format-Fails $SE) })"
        # Enforce version above Audit, options = kit minus Audit Mode, and built from the screening (no Y/N confirmation)
        $PkgE = (Get-Content -LiteralPath $PtrE -Raw).Trim()
        $ME = Read-WdacManifest (Join-Path $PkgE 'Enforce')
        $VE = ($ME.Policies | Where-Object { $_.Type -eq 'Base' } | Select-Object -First 1).Version
        $EOptions = Get-WdacPolicyOptions $ME.PolicyXml
        $WantE = @($KitOptions | Where-Object { $_ -ne 'Enabled:Audit Mode' })
        Assert-That ([version]$VE -gt [version]$VA -and ($EOptions -join '|') -eq ($WantE -join '|') -and $ME.AuditCheck.Confirmed -eq $false) "$K step 1 Enforce options = kit options minus Audit Mode" "Enforce v$VE above Audit v$VA; $($EOptions.Count) option(s)$(if (Test-WdacFilePathProtectionOff $EOptions) { ', option 18 kept' }); confirmed at a prompt: $($ME.AuditCheck.Confirmed)"
        Assert-That ((Test-WdacFilePathProtectionOff @($ME.Options)) -and (Get-FileHash -LiteralPath $EnforceXml -Algorithm SHA256).Hash -eq $EnforceHash) "$K step 1 defaults option 18 on in Enforce" 'manifest records option 18; legacy source untouched'

        # step 2 -Mode Enforce, step 4 (both), then step 3 Enforce and step 4 again
        $S2E = Invoke-WdacStep (Join-Path $Scr '2_GPO_create_gpos.ps1') @{ Mode = 'Enforce'; NoConfirm = $true }
        Assert-That ($S2E.ExitCode -eq 0 -and -not (Format-Fails $S2E)) "$K step 2 Enforce publish" "exit $($S2E.ExitCode)$(if (Format-Fails $S2E) { '; FAIL: ' + (Format-Fails $S2E) })"
        & $CheckPublished $E 'Enforce' $EnforceHash $Other
        $S4 = Invoke-WdacStep (Join-Path $Scr '4_GPO_validate_gpos.ps1')
        $Row = $S4.Rows | Where-Object { $_.Check -eq 'Version order' } | Select-Object -First 1
        Assert-That ($S4.ExitCode -eq 0 -and -not (Format-Fails $S4) -and $Row.Status -eq 'OK') "$K step 4 both GPOs (Audit active)" "exit $($S4.ExitCode), $($Row.Detail)$(if (Format-Fails $S4) { '; FAIL: ' + (Format-Fails $S4) })"
        $S3 = Invoke-WdacStep (Join-Path $Scr '3_GPO_set_mode.ps1') @{ Mode = 'Enforce'; NoConfirm = $true }
        $On = @($Global:WdacSim.Links | Where-Object { $_.Enabled } | ForEach-Object { $_.DisplayName })
        Assert-That ($S3.ExitCode -eq 0 -and $On.Count -eq 1 -and $On[0] -eq $E.Gpo.Enforce) "$K step 3 mode Enforce" "exit $($S3.ExitCode), enabled link: $($On -join ', ')$(if (Format-Fails $S3) { '; FAIL: ' + (Format-Fails $S3) })"
        $S4 = Invoke-WdacStep (Join-Path $Scr '4_GPO_validate_gpos.ps1')
        $Row = $S4.Rows | Where-Object { $_.Check -eq 'Active mode for the OU' } | Select-Object -First 1
        Assert-That ($S4.ExitCode -eq 0 -and -not (Format-Fails $S4) -and $Row.Detail -eq 'Enforce') "$K step 4 validate (Enforce)" "exit $($S4.ExitCode), active mode $($Row.Detail)$(if (Format-Fails $S4) { '; FAIL: ' + (Format-Fails $S4) })"
        $Built[$K] = [pscustomobject]@{ PkgA = $PkgA; PkgE = $PkgE; VA = $VA; VE = $VE }

        # step 5 (first enclave): the FilePath rows (from the published manifest, probed on this computer) and the log-size row.
        # Its other checks FAIL by design here - nothing was deployed from a simulated domain - so only the FilePath summary row
        # is asserted; the FilePath folder rows and the log-size row are recorded as INFO.
        if ($K -eq $Enclaves[0].Key) {
            # An unreachable name FIRST, then this computer: the bad name must be one FAIL row and this computer still checked
            $NoHost = 'wdac-test-nohost.invalid'
            $S5 = Invoke-WdacStep (Join-Path $Scr '5_GPO_validate_endpoint.ps1') @{ ExpectedMode = 'Enforce'; ComputerName = @($NoHost, $env:COMPUTERNAME) }
            $Miss = $S5.Rows | Where-Object { $_.Check -eq "$NoHost not checked" } | Select-Object -First 1
            $Next = @($S5.Rows | Where-Object { $_.Check -like "$env:COMPUTERNAME *" }).Count
            Assert-That ($Miss.Status -eq 'FAIL' -and $Next -gt 0 -and -not @($S5.Rows | Where-Object { $_.Check -eq 'Unexpected error' }).Count) "$K step 5 continues past an unreachable computer" "[$($Miss.Status)] $NoHost; $Next row(s) for $env:COMPUTERNAME after it"
            $Sum = $S5.Rows | Where-Object { $_.Check -eq "$env:COMPUTERNAME FilePath folders" } | Select-Object -First 1
            Assert-That ([bool]$Sum -and (("$($Sum.Detail)" -match 'option 18 present') -eq $Want18)) "$K step 5 FilePath folder rows" "[$($Sum.Status)] $($Sum.Detail)"
            foreach ($W in @($S5.Rows | Where-Object { $_.Check -eq "$env:COMPUTERNAME FilePath folder" })) { Add-TestResult 'INFO' "$K step 5 FilePath folder" $W.Detail }
            $Log = $S5.Rows | Where-Object { $_.Check -eq "$env:COMPUTERNAME CodeIntegrity log" } | Select-Object -First 1
            if ($Log) { Add-TestResult 'INFO' "$K step 5 CodeIntegrity log" "[$($Log.Status)] $($Log.Detail)" }
        }
    }

    # ------------------------------------------------------------ cross-enclave: the same policy everywhere
    # Per mode: the policy sections (options, rules, signers, scenarios) and the GUID must be identical in both enclaves;
    # the .cip must be byte-identical when both built the same version (WARN otherwise)
    $A = $Built[$Enclaves[0].Key]; $B = $Built[$Enclaves[1].Key]
    foreach ($Mode in 'Audit', 'Enforce') {
        $PA = if ($Mode -eq 'Audit') { $A.PkgA } else { $A.PkgE }; $PB = if ($Mode -eq 'Audit') { $B.PkgA } else { $B.PkgE }
        $XA = Get-ChildItem -LiteralPath (Join-Path $PA 'xml') -Filter "$($Settings['PolicyNamePrefix'])-${Mode}_v*.xml" | Select-Object -First 1
        $XB = Get-ChildItem -LiteralPath (Join-Path $PB 'xml') -Filter "$($Settings['PolicyNamePrefix'])-${Mode}_v*.xml" | Select-Object -First 1
        $DA = New-Object System.Xml.XmlDocument; $DA.Load($XA.FullName); $DB = New-Object System.Xml.XmlDocument; $DB.Load($XB.FullName)
        $N2 = New-Object System.Xml.XmlNamespaceManager $DA.NameTable; $N2.AddNamespace('s', 'urn:schemas-microsoft-com:sipolicy')
        $Diff = @('Rules', 'EKUs', 'FileRules', 'Signers', 'SigningScenarios', 'UpdatePolicySigners', 'CiSigners' | Where-Object { $DA.SelectSingleNode("/s:SiPolicy/s:$_", $N2).OuterXml -cne $DB.SelectSingleNode("/s:SiPolicy/s:$_", $N2).OuterXml })
        Assert-That ($Diff.Count -eq 0 -and $DA.SiPolicy.PolicyID -eq $DB.SiPolicy.PolicyID) "Both enclaves: identical $Mode policy" "same GUID $($DA.SiPolicy.PolicyID), options and rules; $($Enclaves[0].Key) v$($DA.SiPolicy.VersionEx), $($Enclaves[1].Key) v$($DB.SiPolicy.VersionEx)$(if ($Diff) { '; differ: ' + ($Diff -join ', ') })"
        $HA = (Get-FileHash -LiteralPath (Join-Path $PA "$Mode\$Guid.cip") -Algorithm SHA256).Hash; $HB = (Get-FileHash -LiteralPath (Join-Path $PB "$Mode\$Guid.cip") -Algorithm SHA256).Hash
        if ($DA.SiPolicy.VersionEx -eq $DB.SiPolicy.VersionEx) { Add-TestResult $(if ($HA -eq $HB) { 'OK' } else { 'WARN' }) "Both enclaves: $Mode .cip" $(if ($HA -eq $HB) { "byte-identical (same version): SHA-256 $HA" } else { "same version but different binaries: $HA / $HB" }) }
    }

    # ------------------------------------------------------------ the real domain and this computer are unchanged
    # Same snapshot as before the stand-ins; any added or missing line is a FAIL
    $RealAfter = Get-WdacRealState $RealOU
    $Changed = @(Compare-Object -ReferenceObject $RealBefore -DifferenceObject $RealAfter | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" })
    Assert-That ($Changed.Count -eq 0) 'Real state unchanged' $(if ($Changed.Count) { $Changed -join ' | ' } else { "$($RealAfter.Count) lines identical before and after: GPOs, links on $RealOU, App Control policies" })
}
# Any STOP or unexpected error ends the run as one FAIL row
catch { Add-TestResult 'FAIL' 'Stopped' $_.Exception.Message }
finally {
    # Remove every stand-in and the simulated domain from this session; WARN if a stand-in survives
    foreach ($N in $Guarded) { if (Test-Path -LiteralPath "Function:\$N") { Remove-Item -LiteralPath "Function:\$N" -Force -ErrorAction SilentlyContinue } }
    $Left = @($Guarded | Where-Object { $C = Get-Command -Name $_ -ErrorAction SilentlyContinue | Select-Object -First 1; $C -and $C.CommandType -eq 'Function' -and -not $C.Module })
    if ($Left.Count) { Add-TestResult 'WARN' 'Stand-ins removed' "still defined in this session: $($Left -join ', ') - close this PowerShell window" }
    Remove-Variable -Name WdacSim -Scope Global -ErrorAction SilentlyContinue
    # Results CSV (once -WorkRoot exists), console table and verdict; stop the transcript only if this test started it
    if (Test-Path -LiteralPath $WorkRoot) {
        $Csv = Join-Path $WorkRoot 'Test-WdacGpoPortability.csv'
        $Results | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding UTF8
    }
    $Results | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
    $Fail = @($Results | Where-Object { $_.Status -eq 'FAIL' }).Count; $Warn = @($Results | Where-Object { $_.Status -eq 'WARN' }).Count
    if ($Fail) { Write-Host "Portability test: FAILED - $Fail fail, $Warn warning(s). Results: $Csv" -ForegroundColor Red }
    elseif ($Warn) { Write-Host "Portability test: PASSED with $Warn warning(s). Results: $Csv" -ForegroundColor Yellow }
    else { Write-Host "Portability test: PASSED. Results: $Csv" -ForegroundColor Green }
    if ($Started) { try { Stop-Transcript | Out-Null } catch { } }
}
# Exit code 1 when any check FAILED, for automation
if (@($Results | Where-Object { $_.Status -eq 'FAIL' }).Count) { exit 1 }
