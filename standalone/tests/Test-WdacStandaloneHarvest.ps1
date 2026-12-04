<#
.SYNOPSIS
    Exercises local harvest, audit proof, and enforcement gates with recorded-shape events and real ConfigCI.
.DESCRIPTION
    Uses scratch policies and mocks CiTool inventory, boot time and event reads. Does not deploy a policy or change logs.
#>
param([string]$WorkRoot = (Join-Path $env:TEMP ('WDAC-Local-' + [guid]::NewGuid().ToString('N').Substring(0,8))))

$ErrorActionPreference = 'Stop'
$Repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$Shared = Join-Path $Repo 'gpo\scripts'
. (Join-Path $Shared 'WDAC-Policy.ps1')
. (Join-Path $Shared 'WDAC-Harvest.ps1')
. (Join-Path $Repo 'standalone\scripts\WDAC-StandaloneHarvest.ps1')
. (Join-Path $Repo 'standalone\scripts\WDAC-Confirm.ps1')
. (Join-Path $Repo 'standalone\scripts\WDAC-Version.ps1')
if ($PSVersionTable.PSEdition -eq 'Core') { Import-Module ConfigCI -UseWindowsPowerShell -WarningAction SilentlyContinue }
else { Import-Module ConfigCI }

function Assert-That([bool]$Condition, [string]$Check) {
    if (-not $Condition) { throw "FAIL: $Check" }
    Write-Host "PASS: $Check"
}
function Assert-Stops([scriptblock]$Action, [string]$Message) {
    $Failure = try { & $Action | Out-Null } catch { $_.Exception.Message }
    if ($Failure -notlike "*$Message*") { throw "FAIL: expected '$Message', got '$Failure'." }
    Write-Host "PASS: rejects $Message"
}
function New-Record([int]$Id, [guid]$Activity, [hashtable]$Fields) {
    $Xml = [xml]'<Event><EventData /></Event>'
    foreach ($Key in $Fields.Keys) {
        $Node = $Xml.CreateElement('Data'); $Node.SetAttribute('Name', $Key); $Node.InnerText = $Fields[$Key]
        [void]$Xml.SelectSingleNode('/Event/EventData').AppendChild($Node)
    }
    $Record = [pscustomobject]@{ Id = $Id; ActivityId = $Activity; TimeCreated = $Boot.AddSeconds(5); Xml = $Xml.OuterXml }
    $Record | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
    return $Record
}
function New-Block([string]$Path, [string]$Sha256, [string]$Flat, [string]$PolicyHash = $Audit.Hash, [switch]$Kernel) {
    $Activity = [guid]::NewGuid()
    New-Record 3076 $Activity @{
        'File Name' = $Path; 'SHA256 Hash' = $Sha256; 'SHA256 Flat Hash' = $Flat; 'PolicyGUID' = $Guid
        'PolicyHash' = $PolicyHash; 'PolicyID' = $Label; 'SI Signing Scenario' = $(if ($Kernel) { '0' } else { '1' })
    }
    New-Record 3089 $Activity @{ PublisherName = 'Test Publisher'; IssuerName = 'Test CA' }
}
function Get-TestCiTool {
    $global:LASTEXITCODE = 0
    $InventoryId = $script:Guid.Trim('{}')
    @{ Policies = @(@{ PolicyID = $InventoryId; BasePolicyID = $InventoryId; FriendlyName = $script:Name; VersionString = $script:Version;
        IsAuthorized = $true; IsOnDisk = $true; IsEnforced = $true; IsSystemPolicy = $false; PolicyOptions = @('Enabled:Audit Mode') }) } | ConvertTo-Json -Depth 4
}
function Get-CimInstance { @{ LastBootUpTime = $Boot } }
function Get-WinEvent {
    [CmdletBinding()]
    param([hashtable]$FilterHashtable, [string]$ListLog, [string]$LogName, [switch]$Oldest, [int]$MaxEvents)
    if ($ListLog) { return @{ IsEnabled = $true } }
    if ($Oldest) { return @{ TimeCreated = $script:OldestTime } }
    if ($script:LogFailure) { throw 'access denied in test fixture' }
    if ($FilterHashtable.Id -contains 3099) { return $script:Activation }
    if ($FilterHashtable.LogName -eq $WdacMsiLog) { return $script:MsiRecords }
    return $script:Events
}
function Invoke-TestHarvest([string]$Stamp, [switch]$ReportOnly) {
    $Window = Get-WdacLocalAuditWindow $Audit
    Invoke-WdacHarvest @{
        Standalone = $true; PolicyGuid = $Guid; AuditVersion = $Version; AuditLabel = $Label; PolicyHash = $Audit.Hash
        AuditXml = $Audit.Xml; BaseXml = $Audit.Xml; SourceDir = $Source; HarvestRoot = $Harvest; HarvestDir = (Join-Path $Harvest $Stamp)
        Stamp = $Stamp; Prefix = 'PAW-WDAC'; Window = @{ Start = $Window.Start; Boot = $Window.Boot }
        Records = $Window.Records; MsiRecords = $Window.MsiRecords; DeviceMap = @{}; Results = (New-WdacResults)
        WorkerPath = (Join-Path $Shared 'WDAC-Harvest-Worker.ps1'); Level = 'FilePublisher'; Fallback = @('Hash')
        ReportOnly = [bool]$ReportOnly; NoConfirm = $true
    }
}

$Compiled = Join-Path $WorkRoot 'compiled'; $Active = Join-Path $WorkRoot 'active'; $Work = Join-Path $WorkRoot 'work'
$Source = Join-Path $WorkRoot 'source'; $Harvest = Join-Path $WorkRoot 'harvest'
New-Item -Path $Compiled, $Active, $Work, $Source, $Harvest -ItemType Directory | Out-Null
$Guid = (Get-Content -LiteralPath (Join-Path $Repo 'policy\PolicyGuid.txt') -Raw).Trim()
$Name = 'PAW-WDAC-Audit-Baseline'; $Label = 'PAW-AUDIT-BASE-v1'
$KitXml = Join-Path $Repo 'policy\Base-Audit.xml'
$Version = "$(Get-WdacVersionsFromXml $KitXml)"
$Archive = Join-Path $Compiled "${Name}_v$Version"
Copy-Item -LiteralPath $KitXml -Destination "$Archive.xml"
Set-CIPolicyIdInfo -FilePath "$Archive.xml" -PolicyName $Name -PolicyId $Label | Out-Null
$Boot = [datetime]::UtcNow.AddMinutes(-2)
$OldestTime = $Boot.AddMinutes(-10)
$Legacy = Join-Path $Work 'legacy.xml'
Copy-Item -LiteralPath "$Archive.xml" -Destination $Legacy
Set-RuleOption -FilePath "$Archive.xml" -Option 18
ConvertFrom-CIPolicy -XmlFilePath "$Archive.xml" -BinaryFilePath "$Archive.cip" | Out-Null
Copy-Item -LiteralPath "$Archive.cip" -Destination (Join-Path $Active "$Guid.cip")
Assert-Stops { Get-WdacLocalAuditSource 'Get-TestCiTool' $Guid $Compiled $Active $Work } 'active Audit revision still includes option 18'
Copy-Item -LiteralPath $Legacy -Destination "$Archive.xml" -Force
ConvertFrom-CIPolicy -XmlFilePath "$Archive.xml" -BinaryFilePath "$Archive.cip" | Out-Null
Copy-Item -LiteralPath "$Archive.cip" -Destination (Join-Path $Active "$Guid.cip") -Force
(Get-Item -LiteralPath "$Archive.cip").LastWriteTimeUtc = $Boot.AddMinutes(-5)
$Audit = Get-WdacLocalAuditSource 'Get-TestCiTool' $Guid $Compiled $Active $Work
Assert-That ($Audit.Label -eq $Label -and $Audit.Hash.Length -eq 64) 'unbraced CiTool IDs resolve to the exact archived Audit binary'
$Activation = New-Record 3099 ([guid]::NewGuid()) @{ PolicyGUID = $Guid; PolicyHash = $Audit.Hash; PolicyIdBuffer = $Label; Status = '0x0' }

$LogFailure = $true
Assert-Stops { Get-WdacLocalAuditWindow $Audit } 'could not read'
$LogFailure = $false
$OldestTime = $Boot.AddSeconds(1)
Assert-Stops { Get-WdacLocalAuditWindow $Audit } 'does not cover the full boot window'
$OldestTime = $Boot.AddMinutes(-10)
$Events = @(New-Block 'C:\Missing\wrong-revision.exe' ('E' * 64) '' ('F' * 64))
Assert-Stops { Invoke-TestHarvest 'wrong-revision' } 'cannot be attributed'

$Exe = (Get-Command git.exe -CommandType Application | Select-Object -First 1).Source
$FallbackHash = 'AB' * 32
$Events = @(New-Block $Exe ('A' * 64) (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash)
$Events += @(New-Block "$env:SystemRoot\System32\notepad.exe" $FallbackHash ('B' * 64) -Kernel)
$Built = Invoke-TestHarvest 'built'
$Merged = Join-Path $Source 'Base-Audit-Merged.xml'
$Evidence = @(Import-Csv -LiteralPath $Built.Outputs.EvidenceCsv)
Assert-That ($Built.Result -eq 'RulesBuilt' -and @($Evidence | Where-Object RuleLevel -eq 'FilePublisher').Count -eq 1) 'unchanged signed file uses native FilePublisher'
$MergedRules = Get-WdacRuleSignatures $Merged
Assert-That ($MergedRules.Contains("Scenario 131 rule Allow[Hash=$FallbackHash]") -and
    -not $MergedRules.Contains("Scenario 12 rule Allow[Hash=$FallbackHash]")) 'changed file uses the audited hash only in its kernel scenario'
Assert-That (((Get-WdacPolicyOptions $Merged) -join '|') -eq ((Get-WdacPolicyOptions $Audit.Xml) -join '|') -and (Get-WdacMissingRules $Audit.Xml $Merged).Count -eq 0) 'merged Audit retains the base rules and leaves option 18 off'
Assert-WdacLocalHarvestRecord $Built $Audit (Get-WdacLocalAuditWindow $Audit) $Merged 'DeployAudit'

$Events = @(New-Block 'C:\Missing\unresolved.exe' '' '')
$Gap = Invoke-TestHarvest 'gap'
$Enforce = Join-Path $Source 'Base-Enforce.xml'
Assert-That ($Gap.Result -eq 'Gaps' -and -not $Gap.Outputs.AuditMergedXml -and -not (Test-Path -LiteralPath $Enforce)) 'unresolved hashes do not create or approve a policy'

# Simulate CiTool loading the stamped and compiled candidate; no machine policy is changed.
$AuditCandidate = Join-Path $Work 'audit-candidate.xml'
Copy-Item -LiteralPath $Merged -Destination $AuditCandidate
$Version = (Get-WdacNextVersion -Known $Audit.Version).Versions[0]
$Next = New-WdacLocalDeploymentCandidate $Audit $AuditCandidate 'DeployAudit' $Version $Work (New-WdacResults)
Assert-That ($Next.Valid -and (Test-Path -LiteralPath $Next.Cip)) 'next Audit candidate compiles at the new version'
$Name = $Next.Name; $Label = $Next.Label
$Archive = Join-Path $Compiled "${Name}_v$Version"
Copy-Item -LiteralPath $AuditCandidate -Destination "$Archive.xml"
Copy-Item -LiteralPath $Next.Cip -Destination "$Archive.cip"
(Get-Item -LiteralPath "$Archive.cip").LastWriteTimeUtc = $Boot.AddSeconds(30)
Copy-Item -LiteralPath "$Archive.cip" -Destination (Join-Path $Active "$Guid.cip") -Force
$Boot = $Boot.AddMinutes(1)
$Audit = Get-WdacLocalAuditSource 'Get-TestCiTool' $Guid $Compiled $Active $Work
$Activation = New-Record 3099 ([guid]::NewGuid()) @{ PolicyGUID = $Guid; PolicyHash = $Audit.Hash; PolicyIdBuffer = $Label; Status = '0x0' }
$Events = @()
Assert-Stops { Assert-WdacLocalHarvestRecord $Built $Audit (Get-WdacLocalAuditWindow $Audit) $Merged 'DeployAudit' } 'exact active Audit revision'
$MsiRecords = @(New-Record 8028 ([guid]::NewGuid()) @{ PolicyGUID = $Guid; FilePath = 'C:\Missing\script.ps1' })
Assert-That ((Invoke-TestHarvest 'msi').Result -eq 'Gaps') 'unhandled AppLocker events cannot produce CLEAN'
$MsiRecords = @()
$Preview = Invoke-TestHarvest 'preview' -ReportOnly
Assert-That ($Preview.Result -eq 'Clean' -and -not (Test-Path -LiteralPath $Enforce) -and (Get-Content -LiteralPath (Join-Path $Harvest 'latest.json') -Raw | ConvertFrom-Json).Stamp -eq 'msi') 'clean preview leaves policy and latest record untouched'
$Clean = Invoke-TestHarvest 'clean'
$Want = @((Get-WdacPolicyOptions $Audit.Xml) | Where-Object { $_ -ne 'Enabled:Audit Mode' })
Assert-That ($Clean.Result -eq 'Clean' -and ((Get-WdacPolicyOptions $Enforce) -join '|') -eq ($Want -join '|') -and
    (Get-WdacMissingRules $Audit.Xml $Enforce).Count -eq 0 -and (Get-WdacMissingRules $Enforce $Audit.Xml).Count -eq 0) 'CLEAN prepares Enforce with the same rules and only Audit Mode removed'
$Window = Get-WdacLocalAuditWindow $Audit
$Saved = Get-Content -LiteralPath (Join-Path $Harvest 'latest.json') -Raw | ConvertFrom-Json
Assert-WdacLocalHarvestRecord $Saved $Audit $Window $Enforce 'Enforce'
$EnforceCandidate = Join-Path $Work 'enforce-candidate.xml'
Copy-Item -LiteralPath $Enforce -Destination $EnforceCandidate
$FinalVersion = (Get-WdacNextVersion -Known $Audit.Version).Versions[0]
$Final = New-WdacLocalDeploymentCandidate $Audit $EnforceCandidate 'Enforce' $FinalVersion $Work (New-WdacResults)
Assert-That ($Final.Valid -and (Test-Path -LiteralPath $Final.Cip)) 'reviewed Enforce candidate compiles against the merged Audit version'
$StaleWindow = $Window.Clone(); $StaleWindow.Boot = $Boot.AddSeconds(1).ToString('o')
Assert-Stops { Assert-WdacLocalHarvestRecord $Clean $Audit $StaleWindow $Enforce 'Enforce' } 'current boot'
Add-Content -LiteralPath $Enforce -Value '<!-- edited since screening -->'
Assert-Stops { Assert-WdacLocalHarvestRecord $Clean $Audit $Window $Enforce 'Enforce' } 'differs from the recorded harvest output'
Write-Host "Standalone harvest checks passed. No policy was deployed. Scratch evidence: $WorkRoot"
