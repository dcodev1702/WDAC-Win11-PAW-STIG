<#
.SYNOPSIS
    Validates the App Control Policy Wizard output (Base-Audit.xml) against this guide and fixes what it safely can,
    proving the result with a real compile.

.DESCRIPTION
    Step 1.1 of the single-device flow: run right AFTER the App Control Policy Wizard saved Base-Audit.xml (Step 1) and
    BEFORE 1_compile_and_deploy.ps1.

    Runs in Windows PowerShell 5.1 or PowerShell 7 (elevated). ConfigCI is a Windows PowerShell module: 5.1 loads it
    natively, PowerShell 7 through the Windows PowerShell compatibility layer. Policy XML is read with XmlDocument.Load /
    [IO.File]::ReadAllText, which decode UTF-8 without a BOM correctly in both editions.

    Checks (each one becomes an OK / FIX / WARN / FAIL finding):
      1. Multiple Policy Format: PolicyType is 'Base Policy' and PolicyID equals BasePolicyID. This cannot be fixed here:
         a FAIL stops the script, and the policy must be recreated in the Wizard.
      2. Rule options: the 10 required options ON (0, 2, 3, 6, 9, 10, 11, 13 Managed Installer, 16, 17) and the 4
         forbidden options OFF (14, 15, 19, 20). Each difference is a FIX. Option 18 (Disabled:Runtime FilePath Rule
         Protection) is KEPT when the base has it (the shared kit does, on purpose) and reported as a WARN: with it,
         FilePath rules are honored on any folder, so every FilePath rule folder must be admin-only in the image.
      3. Both recommended block lists merged: deny rules or denied signers in signing scenario 12 (user mode) and 131
         (kernel mode). WARN when a scenario has none.
      4. The 6 WSL deny rules of the Recommended User Mode Block Rules: WARN, or FIX (removed) with -AllowWSL.
      5. With -ExcludedAppPattern: WARN when the pattern already matches the base policy text.

    The findings are shown and saved to C:\WDAC\Logs\Base-Audit-Validate-<yyyyMMdd-HHmmss>.csv.

    With no FIX findings, or with -ReportOnly, the file is only compile-tested and never changed. Otherwise the original
    is first copied to <name>.wizard-original-<yyyyMMdd-HHmmss>.xml next to it, the fixes are applied with Set-RuleOption
    and Remove-CIPolicyRule, and the result is compiled with ConvertFrom-CIPolicy in a temporary folder. If that compile
    fails, the original is restored and the script stops.

    It never calls CiTool.exe, so nothing is deployed and there is no Y/N prompt. A failed check stops the script with
    a terminating 'STOP:' error.

.PARAMETER BaseXml
    Path of the Wizard base policy to check and fix. Default: C:\WDAC\Source\Base-Audit.xml.

.PARAMETER AllowWSL
    Removes the 6 WSL deny rules that the Recommended User Mode Block Rules add (bash.exe, lxrun.exe, LxssManager.dll,
    wsl.exe, wslconfig.exe, wslhost.exe). Deny always beats allow, so without this switch WSL is blocked once the policy
    is enforced. Default: off (the rules are reported as WARN and kept).

.PARAMETER ExcludedAppPattern
    Optional regular expression for the block-test application you intend to keep BLOCKED (e.g. 'Mozilla|Firefox').
    WARN when the base policy text already matches it, because scripts 4 and 6 would then stop on a false positive.
    Default: '' (the check is skipped).

.PARAMETER ReportOnly
    Shows and logs the findings and compile-tests the file as it is, but applies no fix. Default: off.

.EXAMPLE
    .\0_1_validate_base_policy.ps1 -ExcludedAppPattern 'Mozilla|Firefox'
    Checks and fixes C:\WDAC\Source\Base-Audit.xml and warns if the block-test pattern already matches the policy.

.EXAMPLE
    .\0_1_validate_base_policy.ps1 -AllowWSL
    Also removes the 6 WSL deny rules, so WSL keeps working once the policy is enforced.

.EXAMPLE
    .\0_1_validate_base_policy.ps1 -ReportOnly
    Preview: shows what would be fixed and changes nothing in the policy XML.

.OUTPUTS
    Console findings table and status line; the findings CSV in C:\WDAC\Logs.

.NOTES
    File:      0_1_validate_base_policy.ps1
    Step:      1.1 (Phase 2 - Baseline Audit Policy), after the Wizard (Step 1), before 1_compile_and_deploy.ps1
    Authors:   dcodev1702
    Created:   2026-10-23
    Updated:   2026-12-02 (option 18 is kept when the base has it)
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated session, ConfigCI module (Set-RuleOption,
               Remove-CIPolicyRule, ConvertFrom-CIPolicy)
    Repo:      https://github.com/dcodev1702/WDAC-Win11-PAW-STIG (standalone/scripts)

.LINK
    https://github.com/dcodev1702/WDAC-Win11-PAW-STIG/blob/main/standalone/README.md
#>


param(
    [string]$BaseXml = 'C:\WDAC\Source\Base-Audit.xml',
    # Remove the 6 WSL deny rules that the Recommended User Mode Block Rules add (bash.exe, lxrun.exe, LxssManager.dll,
    # wsl.exe, wslconfig.exe, wslhost.exe). Deny always beats allow, so without this switch WSL is blocked once enforced.
    [switch]$AllowWSL,
    # Optional: regex for the application you intend to keep BLOCKED. Warns if the base policy text already matches it,
    # because scripts 4 and 6 would then stop on a false positive.
    [string]$ExcludedAppPattern = '',
    [switch]$ReportOnly
)

# Fail closed: every error is terminating
$ErrorActionPreference = 'Stop'
# ConfigCI: native in Windows PowerShell 5.1, through the compatibility layer in PowerShell 7 (once per session)
if (-not (Get-Module ConfigCI)) { if ($PSVersionTable.PSEdition -eq 'Core') { Import-Module ConfigCI -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction Stop } else { Import-Module ConfigCI -WarningAction SilentlyContinue -ErrorAction Stop } }
if (-not (Test-Path -LiteralPath $BaseXml)) { throw "STOP: $BaseXml not found. Create it with the App Control Policy Wizard first (Step 1)." }

# Options this guide requires ON / OFF. Option 13 (Managed Installer) is ON: MECM / Intune is the managed installer.
$RequiredOn = @(
    [pscustomobject]@{ Rule = 0;  Option = 'Enabled:UMCI' }
    [pscustomobject]@{ Rule = 2;  Option = 'Required:WHQL' }
    [pscustomobject]@{ Rule = 3;  Option = 'Enabled:Audit Mode' }
    [pscustomobject]@{ Rule = 6;  Option = 'Enabled:Unsigned System Integrity Policy' }
    [pscustomobject]@{ Rule = 9;  Option = 'Enabled:Advanced Boot Options Menu' }
    [pscustomobject]@{ Rule = 10; Option = 'Enabled:Boot Audit On Failure' }
    [pscustomobject]@{ Rule = 11; Option = 'Disabled:Script Enforcement' }
    [pscustomobject]@{ Rule = 13; Option = 'Enabled:Managed Installer' }
    [pscustomobject]@{ Rule = 16; Option = 'Enabled:Update Policy No Reboot' }
    [pscustomobject]@{ Rule = 17; Option = 'Enabled:Allow Supplemental Policies' }
)
$RequiredOff = @(
    [pscustomobject]@{ Rule = 14; Option = 'Enabled:Intelligent Security Graph Authorization' }
    [pscustomobject]@{ Rule = 15; Option = 'Enabled:Invalidate EAs on Reboot' }
    [pscustomobject]@{ Rule = 19; Option = 'Enabled:Dynamic Code Security' }
    [pscustomobject]@{ Rule = 20; Option = 'Enabled:Revoked Expired As Unsigned' }
)
# FileName values of the WSL deny rules in the Recommended User Mode Block Rules
$WslDenyFiles = 'bash.exe', 'lxrun.exe', 'LxssManager.dll', 'wsl.exe', 'wslconfig.exe', 'wslhost.exe'

# One row per check (Status OK / FIX / WARN / FAIL) for the console table and the CSV log
$Findings = New-Object System.Collections.Generic.List[object]
function Add-Finding([string]$Status, [string]$Check, [string]$Detail) {
    $Findings.Add([pscustomobject]@{ Status = $Status; Check = $Check; Detail = $Detail })
}

# (XmlDocument.Load honors the file's own encoding; Get-Content in 5.1 would assume ANSI for BOM-less UTF-8 files)
$Doc = New-Object System.Xml.XmlDocument
$Doc.Load($BaseXml)
$Si = $Doc.SiPolicy
# XPath queries need a prefix ('s') for the SiPolicy namespace
$Ns = New-Object System.Xml.XmlNamespaceManager $Doc.NameTable
$Ns.AddNamespace('s', 'urn:schemas-microsoft-com:sipolicy')

# 1. Multiple-policy format base policy (cannot be fixed here - recreate it in the Wizard)
if ($Si.PolicyType -ne 'Base Policy') { Add-Finding 'FAIL' 'PolicyType' "is '$($Si.PolicyType)'; it must be 'Base Policy'" }
elseif (-not $Si.PolicyID -or $Si.PolicyID -ne $Si.BasePolicyID) { Add-Finding 'FAIL' 'Multiple Policy Format' "PolicyID '$($Si.PolicyID)' must equal BasePolicyID '$($Si.BasePolicyID)' (choose Multiple Policy Format in the Wizard)" }
else { Add-Finding 'OK' 'Multiple Policy Format' "Base Policy, PolicyID = BasePolicyID = $($Si.PolicyID)" }

# 2. Rule options
#    Compare the options present in the XML with the ON / OFF lists above; the fixes are applied further down
$Opts = @($Si.Rules.Rule.Option)
$ToEnable = @($RequiredOn | Where-Object { $Opts -notcontains $_.Option })
$ToDisable = @($RequiredOff | Where-Object { $Opts -contains $_.Option })
foreach ($O in $ToEnable) { Add-Finding 'FIX' "Option $($O.Rule)" "$($O.Option) is missing - will be turned ON" }
foreach ($O in $ToDisable) { Add-Finding 'FIX' "Option $($O.Rule)" "$($O.Option) is present - will be turned OFF" }
# Option 18 is never removed: a base that has it (the shared kit) keeps it on purpose; make the trade-off visible
if ($Opts -contains 'Disabled:Runtime FilePath Rule Protection') { Add-Finding 'WARN' 'Option 18' 'Disabled:Runtime FilePath Rule Protection is present - KEPT. FilePath rules are honored on ANY folder, so every FilePath rule folder must be admin-only in the image (a user-writable one lets anyone who can write there run files, also under Enforce).' }
if ($ToEnable.Count + $ToDisable.Count -eq 0) { Add-Finding 'OK' 'Rule options' 'all 10 required options ON (incl. 13 Managed Installer); all 4 forbidden options OFF' }

# 3. Both recommended block lists merged (Step 1, File Rules screen)
#    Signing scenario 12 = user mode, 131 = kernel mode. A merged block list leaves deny file rules referenced in its
#    scenario, or denied signers.
$DenyIds = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($D in @($Doc.SelectNodes('//s:FileRules/s:Deny', $Ns))) { [void]$DenyIds.Add($D.GetAttribute('ID')) }
foreach ($Scenario in @(@{ Value = '12'; Name = 'Recommended User Mode Block Rules' }, @{ Value = '131'; Name = 'Recommended Kernel Mode Block Rules' })) {
    $Refs = @($Doc.SelectNodes("//s:SigningScenario[@Value='$($Scenario.Value)']//s:FileRuleRef", $Ns) | Where-Object { $DenyIds.Contains($_.GetAttribute('RuleID')) })
    $DeniedSigners = @($Doc.SelectNodes("//s:SigningScenario[@Value='$($Scenario.Value)']//s:DeniedSigner", $Ns))
    if ($Refs.Count + $DeniedSigners.Count -gt 0) { Add-Finding 'OK' $Scenario.Name "$($Refs.Count) deny file rule(s), $($DeniedSigners.Count) denied signer(s) in scenario $($Scenario.Value)" }
    else { Add-Finding 'WARN' $Scenario.Name "no deny rules in scenario $($Scenario.Value) - re-check the merge box on the Wizard's File Rules screen" }
}

# 4. WSL deny rules from the Recommended User Mode Block Rules
$WslRules = @($Doc.SelectNodes('//s:FileRules/s:Deny', $Ns) | Where-Object { $WslDenyFiles -contains $_.GetAttribute('FileName') })
if ($WslRules.Count -eq 0) { Add-Finding 'OK' 'WSL deny rules' 'none present' }
elseif ($AllowWSL) { foreach ($R in $WslRules) { Add-Finding 'FIX' "Deny $($R.GetAttribute('ID'))" "$($R.GetAttribute('FileName')) - will be removed (-AllowWSL)" } }
else { Add-Finding 'WARN' 'WSL deny rules' "$($WslRules.Count) present ($(($WslRules | ForEach-Object { $_.GetAttribute('FileName') }) -join ', ')) - WSL will be BLOCKED once enforced. Re-run with -AllowWSL if WSL must keep working." }

# 5. The block-test application must not already match the base policy (scripts 4 and 6 would stop on a false positive)
if ($ExcludedAppPattern) {
    if ([IO.File]::ReadAllText($BaseXml) -match $ExcludedAppPattern) { Add-Finding 'WARN' 'ExcludedAppPattern' "'$ExcludedAppPattern' already matches text in $BaseXml - pick a more specific pattern" }
    else { Add-Finding 'OK' 'ExcludedAppPattern' "'$ExcludedAppPattern' does not match the base policy" }
}

# ---------------------------------------------------------------- report
$Findings | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
$LogDir = 'C:\WDAC\Logs'
New-Item -Path $LogDir -ItemType Directory -Force | Out-Null
$LogFile = Join-Path $LogDir "Base-Audit-Validate-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
$Findings | Export-Csv -LiteralPath $LogFile -NoTypeInformation
Write-Host "Findings log: $LogFile" -ForegroundColor Cyan

# A FAIL (wrong policy format) cannot be fixed by this script; the findings log is already written
if (@($Findings | Where-Object Status -eq 'FAIL').Count -gt 0) { throw "STOP: $BaseXml is not a Multiple-Policy-Format base policy. Recreate it in the Wizard (Step 1) and re-run." }

# Compiles the XML into a throw-away .cip in a temporary folder: proves ConvertFrom-CIPolicy accepts it, deploys nothing
function Test-Compile([string]$XmlPath) {
    $Work = Join-Path ([IO.Path]::GetTempPath()) ('wdac_validate_' + [guid]::NewGuid().ToString('N'))
    New-Item -Path $Work -ItemType Directory -Force | Out-Null
    try { ConvertFrom-CIPolicy -XmlFilePath $XmlPath -BinaryFilePath (Join-Path $Work 'test.cip') -ErrorAction Stop | Out-Null }
    finally { Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue }
}

$Fixes = @($Findings | Where-Object Status -eq 'FIX')
$Warnings = @($Findings | Where-Object Status -eq 'WARN').Count
$WarnText = if ($Warnings) { " Review the $Warnings WARN finding(s) above before continuing." } else { '' }
# Nothing to fix, or -ReportOnly: compile-test the file as it is and stop without changing it
if ($Fixes.Count -eq 0 -or $ReportOnly) {
    try { Test-Compile $BaseXml } catch { throw "STOP: $BaseXml does not compile: $($_.Exception.Message)" }
    if ($Fixes.Count -eq 0 -and -not $Warnings) { Write-Host "PASSED: $BaseXml matches this guide and compiles. No changes were needed." -ForegroundColor Green }
    elseif ($Fixes.Count -eq 0) { Write-Host "PASSED with warnings: $BaseXml compiles and was not changed.$WarnText" -ForegroundColor Yellow }
    else { Write-Host "PASSED (-ReportOnly): $BaseXml compiles; $($Fixes.Count) fix(es) above were NOT applied.$WarnText" -ForegroundColor Yellow }
    return
}

# Back up the Wizard original, then apply the fixes: missing options ON, forbidden options deleted, WSL deny rules
# removed (-AllowWSL only)
$Backup = Join-Path (Split-Path -Parent $BaseXml) ([IO.Path]::GetFileNameWithoutExtension($BaseXml) + ".wizard-original-$(Get-Date -Format 'yyyyMMdd-HHmmss').xml")
Copy-Item -LiteralPath $BaseXml -Destination $Backup -ErrorAction Stop
foreach ($O in $ToEnable) { Set-RuleOption -FilePath $BaseXml -Option $O.Rule -ErrorAction Stop }
foreach ($O in $ToDisable) { Set-RuleOption -FilePath $BaseXml -Option $O.Rule -Delete -ErrorAction Stop }
if ($AllowWSL) { foreach ($R in $WslRules) { Remove-CIPolicyRule -FilePath $BaseXml -Id $R.GetAttribute('ID') -ErrorAction Stop | Out-Null } }

# Prove the fixed file compiles; if it does not, put the original back
try { Test-Compile $BaseXml }
catch {
    Copy-Item -LiteralPath $Backup -Destination $BaseXml -Force
    throw "STOP: the fixed policy does not compile ($($_.Exception.Message)). $BaseXml was restored from $Backup."
}
Write-Host "PASSED: $($Fixes.Count) fix(es) applied to $BaseXml and it compiles. Original saved as $Backup.$WarnText" -ForegroundColor $(if ($Warnings) { 'Yellow' } else { 'Green' })
