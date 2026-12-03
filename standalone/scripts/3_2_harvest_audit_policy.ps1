<#
.SYNOPSIS
    Harvests local CodeIntegrity 3076 and 3089 events without the App Control Policy Wizard.
.DESCRIPTION
    Run elevated after deploying a standalone Audit revision with option 18, rebooting, and testing the required apps.
    Harvest (default) reports candidates and stages Base-Audit-Merged.xml, or Base-Enforce.xml when screening is CLEAN.
    It never deploys a policy. DeployAudit applies a reviewed merge; reboot and harvest again. Enforce rechecks the
    current Audit window and applies the exact screened rules with Audit Mode off and option 18 retained.
.PARAMETER Mode
    Harvest, DeployAudit or Enforce. Default: Harvest.
.PARAMETER ExcludedAppPattern
    Regex for intentionally blocked applications. Supply it when harvesting; Enforce reuses the recorded value.
.PARAMETER AllowPublisherFallback
    Consider broader Publisher rules when ConfigCI cannot produce FilePublisher. Cannot be combined with -NoConfirm.
.PARAMETER ReportOnly
    Reports the harvest plan without staging candidate XML or updating latest.json.
.PARAMETER NoConfirm
    Skips the interactive approval. Use only after reviewing the software and proposed rules.
#>
param(
    [ValidateSet('Harvest', 'DeployAudit', 'Enforce')][string]$Mode = 'Harvest',
    [string]$ExcludedAppPattern = '',
    [switch]$AllowPublisherFallback,
    [switch]$ReportOnly,
    [switch]$NoConfirm
)

$ErrorActionPreference = 'Stop'
if ($Mode -ne 'Harvest' -and ($ReportOnly -or $AllowPublisherFallback -or $PSBoundParameters.ContainsKey('ExcludedAppPattern'))) {
    throw 'STOP: -ReportOnly, -AllowPublisherFallback and -ExcludedAppPattern are only for Harvest mode.'
}
if ($AllowPublisherFallback -and $NoConfirm) { throw 'STOP: broad Publisher fallback requires interactive approval.' }
if ($ExcludedAppPattern) { [void][regex]::new($ExcludedAppPattern) }
$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]::new($Identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'STOP: run the standalone harvester from an elevated PowerShell session.'
}

$Shared = if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'WDAC-Harvest.ps1') -PathType Leaf) {
    $PSScriptRoot
} else {
    Join-Path $PSScriptRoot '..\..\gpo\scripts'
}
foreach ($Helper in 'WDAC-Policy.ps1', 'WDAC-Harvest.ps1', 'WDAC-Harvest-Worker.ps1') {
    if (-not (Test-Path -LiteralPath (Join-Path $Shared $Helper) -PathType Leaf)) {
        throw "STOP: $Helper not found. Run from the repository or copy the shared harvest helpers next to this script."
    }
}
. (Join-Path $Shared 'WDAC-Policy.ps1')
. (Join-Path $Shared 'WDAC-Harvest.ps1')
. "$PSScriptRoot\WDAC-StandaloneHarvest.ps1"
. "$PSScriptRoot\WDAC-Version.ps1"
. "$PSScriptRoot\WDAC-Confirm.ps1"
if (-not (Get-Module ConfigCI)) {
    if ($PSVersionTable.PSEdition -eq 'Core') { Import-Module ConfigCI -UseWindowsPowerShell -WarningAction SilentlyContinue }
    else { Import-Module ConfigCI }
}

$Source = 'C:\WDAC\Source'
$Compiled = 'C:\WDAC\Compiled'
$HarvestRoot = 'C:\WDAC\Harvest'
$CiTool = Join-Path $env:SystemRoot 'System32\CiTool.exe'
$ActiveDir = Join-Path $env:SystemRoot 'System32\CodeIntegrity\CiPolicies\Active'
$Guid = ([guid](Get-Content -LiteralPath (Join-Path $Source 'PolicyGuid.txt') -Raw).Trim()).ToString('B').ToUpperInvariant()
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$Run = Join-Path $HarvestRoot $Stamp
$Work = Join-Path $Run 'work'
New-Item -Path $Work -ItemType Directory -Force | Out-Null
$Audit = Get-WdacLocalAuditSource $CiTool $Guid $Compiled $ActiveDir $Work
$Screen = Get-WdacLocalAuditWindow $Audit
$R = New-WdacResults
$Context = @{
    Standalone = $true; PolicyGuid = $Guid; AuditVersion = $Audit.Version; AuditLabel = $Audit.Label; PolicyHash = $Audit.Hash
    AuditXml = $Audit.Xml; BaseXml = $Audit.Xml; SourceDir = $Source; HarvestRoot = $HarvestRoot; HarvestDir = $Run; Stamp = $Stamp
    Results = $R; DeviceMap = (Get-WdacDeviceMap); WorkerPath = (Join-Path $Shared 'WDAC-Harvest-Worker.ps1'); Prefix = 'PAW-WDAC'
    Level = 'FilePublisher'; Fallback = $(if ($AllowPublisherFallback) { @('Publisher', 'Hash') } else { @('Hash') })
    ExcludedAppPattern = $ExcludedAppPattern; ReportOnly = [bool]$ReportOnly; NoConfirm = [bool]$NoConfirm
    Window = @{ Since = 'Boot'; Start = $Screen.Start; End = $Screen.End; Boot = $Screen.Boot }
    Records = $Screen.Records; MsiRecords = $Screen.MsiRecords
}

if ($Mode -eq 'Harvest') {
    try { $Record = Invoke-WdacHarvest $Context }
    finally { $R | Format-Table -AutoSize -Wrap | Out-String -Width 180 | Write-Host }
    if ($Record.Result -eq 'RulesBuilt') {
        Write-Host 'Next: run this script with -Mode DeployAudit, reboot, test your applications, then harvest again.' -ForegroundColor Cyan
    }
    elseif ($Record.Result -eq 'Clean' -and -not $ReportOnly) {
        Write-Host 'Next: run this script with -Mode Enforce when ready to apply enforcement.' -ForegroundColor Cyan
    }
    elseif ($Record.Result -eq 'Gaps' -and -not $ReportOnly) {
        throw "STOP: unresolved audit gaps. Nothing was staged. Review $($Record.Outputs.EvidenceMd)."
    }
    return
}

$Latest = Join-Path $HarvestRoot 'latest.json'
if (-not (Test-Path -LiteralPath $Latest -PathType Leaf)) { throw 'STOP: run Harvest before deploying a candidate.' }
$LatestHash = (Get-FileHash -LiteralPath $Latest -Algorithm SHA256).Hash
$Record = Get-Content -LiteralPath $Latest -Raw -Encoding UTF8 | ConvertFrom-Json
$IsAudit = $Mode -eq 'DeployAudit'
$Candidate = Join-Path $Source $(if ($IsAudit) { 'Base-Audit-Merged.xml' } else { 'Base-Enforce.xml' })
Assert-WdacLocalHarvestRecord $Record $Audit $Screen $Candidate $Mode
$Xml = Join-Path $Work 'candidate.xml'
Copy-Item -LiteralPath $Candidate -Destination $Xml
Assert-WdacLocalHarvestRecord $Record $Audit $Screen $Xml $Mode

$Version = (Get-WdacNextVersion -Known (@($Audit.Version) + @(Get-WdacVersionsFromArchive -Folder $Compiled -Name 'PAW-WDAC-Audit-Baseline', 'PAW-WDAC-Audit-Merged', 'PAW-WDAC-Enforced') +
    @(Get-WdacVersionsFromGpoPackages $Guid))).Versions[0]
$Deployment = New-WdacLocalDeploymentCandidate $Audit $Xml $Mode $Version $Work $R
$Name = $Deployment.Name
$R | Format-Table -AutoSize -Wrap | Out-String -Width 180 | Write-Host
if (-not $Deployment.Valid) { throw 'STOP: the deployment candidate did not pass validation.' }

Confirm-WdacChange -NoConfirm:$NoConfirm -Action "apply $Name v$Version on $env:COMPUTERNAME" -Detail @(
    "This replaces Audit v$($Audit.Version) for $Guid. Review $($Record.Outputs.EvidenceMd).",
    $(if ($IsAudit) { 'Audit Mode stays ON. Reboot and repeat the application tests after deploying.' } else { 'Audit Mode turns OFF. Files not allowed by the policy will be blocked.' })
)
if ((Get-WdacLocalActiveAudit $CiTool $Guid).VersionString -ne "$($Audit.Version)") {
    throw 'STOP: the active Audit version changed after review. Run Harvest again.'
}
if (-not $IsAudit) {
    $Fresh = Get-WdacLocalAuditWindow $Audit
    Assert-WdacLocalHarvestRecord $Record $Audit $Fresh $Candidate $Mode
    $Context.HarvestDir = Join-Path $Run 'recheck'
    $Context.ReportOnly = $true
    $Context.ExcludedAppPattern = "$($Record.ExcludedAppPattern)"
    $Context.Records = $Fresh.Records; $Context.MsiRecords = $Fresh.MsiRecords
    $Context.Window.End = $Fresh.End
    $Context.Results = New-WdacResults
    $Check = Invoke-WdacHarvest $Context
    if ($Check.Result -ne 'Clean') { throw "STOP: the current Audit window is no longer CLEAN. Review $($Check.Outputs.EvidenceMd) and run Harvest again." }
}
if ((Get-FileHash -LiteralPath $Audit.ActiveCip -Algorithm SHA256).Hash -ne $Audit.Hash) {
    throw 'STOP: the active Audit policy changed before deployment. Run Harvest again.'
}
if ((Get-FileHash -LiteralPath $Latest -Algorithm SHA256).Hash -ne $LatestHash) {
    throw 'STOP: a newer harvest changed the deployment record. Review it before deploying.'
}

$Archive = Join-Path $Compiled "${Name}_v$Version"
if ((Test-Path -LiteralPath "$Archive.cip") -or (Test-Path -LiteralPath "$Archive.xml")) {
    throw "STOP: archive v$Version already exists. Run the deployment again to allocate a new version."
}
Copy-Item -LiteralPath $Deployment.Cip -Destination "$Archive.cip"
Copy-Item -LiteralPath $Xml -Destination "$Archive.xml"
$Out = & $CiTool --update-policy "$Archive.cip" -json
if ($LASTEXITCODE -ne 0) { throw "STOP: CiTool failed to apply the policy (exit $LASTEXITCODE)." }
$Operation = ($Out | ConvertFrom-Json).OperationResult
if ($null -eq $Operation -or $Operation -ne 0) { throw "STOP: CiTool did not confirm policy application (OperationResult '$Operation'). Check the active policy with CiTool." }
Copy-Item -LiteralPath $Xml -Destination $Candidate -Force
if ($IsAudit) {
    $StartFile = 'C:\WDAC\Events\ScreenStart.txt'
    (Get-Date).ToString('o') | Set-Content -LiteralPath $StartFile
    Write-Host "Applied Audit v$Version. Reboot, test the required applications, then run Harvest again." -ForegroundColor Green
}
else {
    Get-FileHash -LiteralPath "$Archive.cip" -Algorithm SHA256 | Format-List
    Write-Host "Applied Enforce v$Version. Run the DISA STIG check to verify enforcement." -ForegroundColor Green
}
