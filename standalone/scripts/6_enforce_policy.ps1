<#
.SYNOPSIS
    Pre-deployment gate, stamp v3, compile, and apply the ENFORCED App Control base policy (Audit Mode is the only option
    turned off). With -PrepareOnly it prepares and checks Base-Enforce.xml without compiling or deploying it.

.DESCRIPTION
    Step 7 of the single-device App Control for Business (WDAC) flow. Run it after 5_audit_merged_events.ps1 prepared
    Base-Enforce.xml and Audit Mode was turned off in the App Control Policy Wizard (Step 6).

    1. Uses the newest C:\WDAC\Source\Base-Enforce*.xml (a Wizard save such as Base-Enforce_v10.0.0.0.xml, or the
       timestamped copy from script 5) and copies it over Base-Enforce.xml. The Base-Enforce.xml it replaces is kept first
       as C:\WDAC\Compiled\PAW-WDAC-Enforced_v<its version>.xml (unless that file exists).
    2. Turns options 0, 2, 6, 9, 10, 11, 13, 16, 17 ON and options 3 (Audit Mode), 14, 15, 19, 20 OFF. Option 18
       (Disabled:Runtime FilePath Rule Protection) is kept when the screened audit policy has it, removed otherwise.
    3. Stamps PolicyName PAW-WDAC-Enforced, PolicyId label PAW-ENFORCED-v3 and the next date-based version (YYYY.MM.DD.N,
       from WDAC-Version.ps1), higher than every known version. The PolicyID GUID is never reset.
    4. Gate, against the screened C:\WDAC\Source\Base-Audit-Merged.xml: no uncompilable FileAttrib rule; PolicyID equal to
       C:\WDAC\Source\PolicyGuid.txt and to BasePolicyID; Audit Mode removed and the ONLY screened option turned off; UMCI,
       Boot Audit On Failure and Allow Supplemental Policies ON; -ExcludedAppPattern not found in the XML.
    5. Asks "Continue? [Y/N]" (WDAC-Confirm.ps1), compiles C:\WDAC\Compiled\{PolicyID}.cip, archives the .cip and its XML as
       PAW-WDAC-Enforced_v<version>.cip / .xml, prints the SHA-256 of the .cip, and applies it live with
       CiTool.exe --update-policy (no reboot).

    Steps 1-3 edit C:\WDAC\Source\Base-Enforce.xml in place. A failed check, an N answer, or a non-interactive session
    without -NoConfirm stops the script with a "STOP:" error before anything is compiled into C:\WDAC\Compiled or deployed.
    From the moment CiTool applies the policy, every file it does not allow is blocked (Event 3077).

    -PrepareOnly stops after step 4 and a compile test in a temporary folder: no prompt, nothing written to
    C:\WDAC\Compiled, nothing deployed. Base-Enforce.xml is then ready for the GPO guide (1_GPO_build_packages.ps1).

    Runs in Windows PowerShell 5.1 or PowerShell 7 (elevated). ConfigCI is a Windows PowerShell module: 5.1 loads it
    natively, PowerShell 7 through the Windows PowerShell compatibility layer. Policy XML is read with XmlDocument.Load /
    [IO.File]::ReadAllText, which decode UTF-8 without a BOM correctly in both editions.

.PARAMETER ExcludedAppPattern
    Optional regular expression for an application that must NOT be allowed by this policy (the block-test app), for
    example 'Mozilla|Firefox'. It is matched against the whole Base-Enforce.xml text; a match stops the gate.
    Default: '' (check skipped).

.PARAMETER PrepareOnly
    Prepare and check C:\WDAC\Source\Base-Enforce.xml (Audit Mode OFF, options, name, next version, gate, compile TEST)
    but do NOT compile it into C:\WDAC\Compiled or deploy it. For the GPO guide, when this reference device stays in Audit
    and the GPOs deploy the policy. Default: off.

.PARAMETER NoConfirm
    Skip the "Continue? [Y/N]" confirmation before the policy is deployed (automation such as MECM or a scheduled task).
    The summary is still printed. Default: off (ask; a non-interactive session without -NoConfirm stops).

.EXAMPLE
    .\6_enforce_policy.ps1 -ExcludedAppPattern 'Mozilla|Firefox'
    Gates, asks Y/N, compiles and enforces the policy; stops if the block-test app appears in the policy.

.EXAMPLE
    .\6_enforce_policy.ps1 -PrepareOnly -ExcludedAppPattern 'Mozilla|Firefox'
    Prepares and checks Base-Enforce.xml for the GPO guide; nothing is compiled into C:\WDAC\Compiled or deployed.

.EXAMPLE
    .\6_enforce_policy.ps1 -NoConfirm
    Unattended run (MECM, scheduled task): no prompt; the summary is still printed and the policy is enforced.

.NOTES
    File:      6_enforce_policy.ps1
    Step:      7 - enforce (after 5_audit_merged_events.ps1 and Wizard Step 6); next: 7_DISA_STIG_CHECK.ps1
    Authors:   dcodev1702
    Created:   2026-10-22
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated console (elevation is not checked by the script).
               ConfigCI module, CiTool.exe (Windows 11 22H2 or later),
               WDAC-Version.ps1 and WDAC-Confirm.ps1 in the same folder, C:\WDAC\Source\PolicyGuid.txt (script 1) and
               Base-Audit-Merged.xml (script 4).
    Repo:      https://github.com/dcodev1702/WDAC-Win11-PAW-STIG (standalone/scripts)

.LINK
    https://github.com/dcodev1702/WDAC-Win11-PAW-STIG/blob/main/standalone/README.md
#>

param(
    # Optional: regex for an application that must NOT be allowed by this policy, e.g. 'MyBlockedApp' (empty = skip the check)
    [string]$ExcludedAppPattern = '',
    # Prepare and check C:\WDAC\Source\Base-Enforce.xml (Audit Mode OFF, options, name, next version, gate, compile TEST) but do
    # NOT compile it into C:\WDAC\Compiled or deploy it. For the GPO guide, when this reference device stays in Audit and the
    # GPOs deploy the policy (1_GPO_build_packages.ps1 reads Base-Enforce.xml).
    [switch]$PrepareOnly,
    # Skip the Y/N confirmation before the policy is deployed (automation such as MECM); default: ask
    [switch]$NoConfirm
)

# ConfigCI (Set-RuleOption, Set-CIPolicyIdInfo, Set-CIPolicyVersion, ConvertFrom-CIPolicy) loads natively in Windows PowerShell 5.1 and through the compatibility layer in PowerShell 7
if (-not (Get-Module ConfigCI)) { if ($PSVersionTable.PSEdition -eq 'Core') { Import-Module ConfigCI -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction Stop } else { Import-Module ConfigCI -WarningAction SilentlyContinue -ErrorAction Stop } }

# The one PolicyID GUID for every revision, saved by 1_compile_and_deploy.ps1; the gate below requires the same GUID
$PolicyGuid = (Get-Content -LiteralPath 'C:\WDAC\Source\PolicyGuid.txt' -Raw -ErrorAction Stop).Trim()

# If the Wizard wrote a version-suffixed file (e.g., Base-Enforce_v*.xml), normalize it to Base-Enforce.xml
# (the same applies to script 5's Base-Enforce_<timestamp>.xml: the newest Base-Enforce*.xml by LastWriteTime wins)
$LatestEnforceXml = Get-ChildItem -Path 'C:\WDAC\Source' -Filter 'Base-Enforce*.xml' |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
if (-not $LatestEnforceXml) { throw 'STOP: No Base-Enforce*.xml found in C:\WDAC\Source. Run 5_audit_merged_events.ps1 first (it prepares Base-Enforce.xml once the screening is clean), then open it in the Wizard (Step 6).' }
$EnforceXml = 'C:\WDAC\Source\Base-Enforce.xml'
if ($LatestEnforceXml.FullName -ne $EnforceXml) {
    # Keep the reference this replaces as C:\WDAC\Compiled\PAW-WDAC-Enforced_v<its version>.xml (unless that copy exists)
    if (Test-Path -LiteralPath $EnforceXml) {
        $PrevDoc = New-Object System.Xml.XmlDocument
        $PrevDoc.Load($EnforceXml)
        $PrevCopy = "C:\WDAC\Compiled\PAW-WDAC-Enforced_v$($PrevDoc.SiPolicy.VersionEx).xml"
        if (-not (Test-Path -LiteralPath $PrevCopy)) { Copy-Item -LiteralPath $EnforceXml -Destination $PrevCopy -ErrorAction Stop; Write-Host "Previous Base-Enforce.xml kept as $PrevCopy" -ForegroundColor Cyan }
    }
    Copy-Item -LiteralPath $LatestEnforceXml.FullName -Destination $EnforceXml -Force -ErrorAction Stop
}

# The screened audit policy is the reference: enforcing must turn Audit Mode off and nothing else
$AuditXml = 'C:\WDAC\Source\Base-Audit-Merged.xml'
if (-not (Test-Path -LiteralPath $AuditXml)) { throw "STOP: $AuditXml not found. It is the reference that proves Audit Mode is the only option being turned off. Run 4_merge_audit_base_and_events_policies.ps1 first." }
# XmlDocument.Load, not Get-Content: see the encoding note under 3. below
$AuditDoc = New-Object System.Xml.XmlDocument
$AuditDoc.Load($AuditXml)
$AuditOptions = @($AuditDoc.SiPolicy.Rules.Rule.Option)

# 1. Guarantee Enforce Mode options (Audit Mode OFF, Boot Audit ON, Supplemental ON, UMCI ON, Script Enforcement Disabled)
#    ON:  0 UMCI, 2 WHQL, 6 Unsigned System Integrity Policy, 9 Advanced Boot Options Menu, 10 Boot Audit On Failure,
#         11 Disabled:Script Enforcement, 13 Managed Installer, 16 Update Policy No Reboot, 17 Allow Supplemental Policies
#    OFF: 3 Audit Mode, 14 ISG, 15 Invalidate EAs on Reboot, 19 Dynamic Code Security, 20 Revoked Expired As Unsigned;
#         18 Disabled:Runtime FilePath Rule Protection only when the screened audit policy doesn't have it (the gate below
#         requires every screened option except Audit Mode to stay)
foreach ($OptOn in @(0, 2, 6, 9, 10, 11, 13, 16, 17)) {
    Set-RuleOption -FilePath $EnforceXml -Option $OptOn -ErrorAction Stop
}
$Keep18 = $AuditOptions -contains 'Disabled:Runtime FilePath Rule Protection'
foreach ($OptOff in @(@(3, 14, 15, 18, 19, 20) | Where-Object { -not ($_ -eq 18 -and $Keep18) })) {
    # Option 3 = Enabled:Audit Mode -> Deleting Option 3 guarantees ENFORCE MODE!
    Set-RuleOption -FilePath $EnforceXml -Option $OptOff -Delete -ErrorAction Stop
}

# 2. Stamp helpful PolicyName, PolicyId, and the next version - YYYY.MM.DD.N, higher than the screened audit policy and
#    anything active (WDAC-Version.ps1) - DO NOT use -ResetPolicyID!
. "$PSScriptRoot\WDAC-Version.ps1"
#    Known versions: CiTool (this GUID), the screened audit XML, the archived .cip files of all three stages, and the GPO
#    packages built on this device
$Known = @(Get-WdacActivePolicyVersion $PolicyGuid) + @(Get-WdacVersionsFromXml $AuditXml) + @(Get-WdacVersionsFromArchive -Name 'PAW-WDAC-Audit-Baseline', 'PAW-WDAC-Audit-Merged', 'PAW-WDAC-Enforced') + @(Get-WdacVersionsFromGpoPackages $PolicyGuid)
$Next = Get-WdacNextVersion -Known $Known
$Version = $Next.Versions[0]
Write-Host "Policy version $Version ($($Next.Basis); highest known: $($Next.Highest))" -ForegroundColor Cyan
#    PolicyName / PolicyId are friendly labels only; the PolicyID GUID stays the same
Set-CIPolicyIdInfo -FilePath $EnforceXml -PolicyName 'PAW-WDAC-Enforced' -PolicyId 'PAW-ENFORCED-v3' -ErrorAction Stop
Set-CIPolicyVersion -FilePath $EnforceXml -Version $Version -ErrorAction Stop

# 3. Verify Multi-Policy Suitability & Enforce Readiness before compiling
#    (XmlDocument.Load honors the file's own encoding; Get-Content in 5.1 would assume ANSI for BOM-less UTF-8 files)
$EnfDoc = New-Object System.Xml.XmlDocument
$EnfDoc.Load($EnforceXml)

#    3a. ConvertFrom-CIPolicy rejects any FileAttrib rule that has no name/hash/path attribute (typically a Wizard FilePublisher
#        rule for a file without version info) with: "There is invalid file rule with ID ID_FILEATTRIB_..."
$BadAttribs = @($EnfDoc.SiPolicy.FileRules.FileAttrib | Where-Object {
    -not ($_.HasAttribute('FileName') -or $_.HasAttribute('InternalName') -or $_.HasAttribute('FileDescription') -or
          $_.HasAttribute('ProductName') -or $_.HasAttribute('PackageFamilyName') -or $_.HasAttribute('Hash') -or $_.HasAttribute('FilePath'))
})
if ($BadAttribs.Count -gt 0) {
    foreach ($Bad in $BadAttribs) {
        $Signers = @($EnfDoc.SiPolicy.Signers.Signer | Where-Object { $_.FileAttribRef.RuleID -contains $Bad.ID } | ForEach-Object { "$($_.Name) [$($_.ID)]" })
        Write-Host "Invalid FileAttrib rule: $($Bad.ID)  (used by signer: $($Signers -join ', '))" -ForegroundColor Red
        Write-Host "    $($Bad.OuterXml)" -ForegroundColor DarkYellow
    }
    throw "STOP: $($BadAttribs.Count) FileAttrib rule(s) above cannot be compiled. Run 3_1_validate_winevent_rules.ps1 on Events-Allow.xml, re-run script 4, then repeat Step 6."
}

#    3b. Multi-policy format, enforce-mode options, and the optional excluded application
$Opts = @($EnfDoc.SiPolicy.Rules.Rule.Option)
#    Audit Mode must be the ONLY option that was enabled in the screened audit policy and is not enabled now
$OtherOptionsTurnedOff = @($AuditOptions | Where-Object { $_ -ne 'Enabled:Audit Mode' -and $Opts -notcontains $_ })
$OptionsAdded = @($Opts | Where-Object { $AuditOptions -notcontains $_ })
#    The block-test app pattern is matched against the raw XML text (rule names, file names, signers);
#    ReadAllText reads UTF-8 without a BOM correctly, unlike 5.1's Get-Content
$HasExcludedApp = $false
if ($ExcludedAppPattern) { $HasExcludedApp = [IO.File]::ReadAllText($EnforceXml) -match $ExcludedAppPattern }
$Check = [pscustomobject]@{
    PolicyName              = ($EnfDoc.SiPolicy.Settings.Setting | Where-Object ValueName -eq 'Name').Value.String
    PolicyIdLabel           = ($EnfDoc.SiPolicy.Settings.Setting | Where-Object ValueName -eq 'Id').Value.String
    PolicyType              = $EnfDoc.SiPolicy.PolicyType
    PolicyID_GUID           = $EnfDoc.SiPolicy.PolicyID
    BasePolicyID_GUID       = $EnfDoc.SiPolicy.BasePolicyID
    SameGuidAsAudit         = ($EnfDoc.SiPolicy.PolicyID -ieq $PolicyGuid)
    MultiPolicyFormatValid  = ($EnfDoc.SiPolicy.PolicyID -eq $EnfDoc.SiPolicy.BasePolicyID -and [bool]$EnfDoc.SiPolicy.PolicyID)
    VersionEx               = $EnfDoc.SiPolicy.VersionEx
    AuditModeRemoved        = ($Opts -notcontains 'Enabled:Audit Mode')
    OnlyAuditModeTurnedOff  = ($OtherOptionsTurnedOff.Count -eq 0)
    OtherOptionsTurnedOff   = ($OtherOptionsTurnedOff -join ', ')
    OptionsAdded            = ($OptionsAdded -join ', ')
    UMCI_Enabled            = ($Opts -contains 'Enabled:UMCI')
    BootAuditEnabled        = ($Opts -contains 'Enabled:Boot Audit On Failure')
    AllowSupplemental       = ($Opts -contains 'Enabled:Allow Supplemental Policies')
    ScriptEnforceDisabled   = ($Opts -contains 'Disabled:Script Enforcement')
    UpdateNoRebootEnabled   = ($Opts -contains 'Enabled:Update Policy No Reboot')
    ExcludedAppInPolicy     = $HasExcludedApp
}
$Check | Format-List

#    Spell out which screened options went missing; the gate itself is the condition below (ScriptEnforceDisabled,
#    UpdateNoRebootEnabled and OptionsAdded are shown for information only)
if (-not $Check.OnlyAuditModeTurnedOff) {
    Write-Host "Audit Mode must be the only option turned off, but these screened options are missing from Base-Enforce.xml: $($OtherOptionsTurnedOff -join ', ')" -ForegroundColor Red
    Write-Host 'Switch them back ON in the Wizard. If they are options this guide requires OFF (ISG, Invalidate EAs, Dynamic Code Security, Revoked Expired As Unsigned), re-run script 4 to clean the audit policy and re-screen.' -ForegroundColor Red
}
if (-not ($Check.SameGuidAsAudit -and $Check.MultiPolicyFormatValid -and $Check.AuditModeRemoved -and $Check.OnlyAuditModeTurnedOff -and $Check.UMCI_Enabled -and $Check.BootAuditEnabled -and $Check.AllowSupplemental -and -not $Check.ExcludedAppInPolicy)) {
    throw 'STOP: Pre-deployment verification failed! Review the False property above before applying.'
}
Write-Host 'PRE-DEPLOYMENT CHECK PASSED: Policy is Enforce-ready and Multi-Policy compliant!' -ForegroundColor Green
Write-Host 'Audit Mode is the ONLY option turned off. Options that stay ENABLED in the enforced policy:' -ForegroundColor Green
$Opts | Sort-Object | ForEach-Object { Write-Host "  $_" }

if ($PrepareOnly) {
    # Compile TEST in a temp folder only: proves the prepared reference compiles. Nothing goes to C:\WDAC\Compiled or to CiTool.
    $TestDir = Join-Path ([IO.Path]::GetTempPath()) ('wdac_prepare_' + [guid]::NewGuid().ToString('N'))
    New-Item -Path $TestDir -ItemType Directory -Force | Out-Null
    try {
        try { ConvertFrom-CIPolicy -XmlFilePath $EnforceXml -BinaryFilePath (Join-Path $TestDir 'test.cip') -ErrorAction Stop | Out-Null }
        catch { throw "STOP: Compiling $EnforceXml failed: $($_.Exception.Message) Nothing was deployed." }
        $TestBytes = (Get-Item -LiteralPath (Join-Path $TestDir 'test.cip')).Length
    }
    finally { Remove-Item -LiteralPath $TestDir -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host "PREPARED (-PrepareOnly): $EnforceXml = $($Check.PolicyName) v$Version, Audit Mode OFF, compile test $TestBytes bytes. Nothing was compiled into C:\WDAC\Compiled or deployed; the active policy is unchanged." -ForegroundColor Green
    Write-Host 'Next (GPO guide): 1_GPO_build_packages.ps1, 2_GPO_create_gpos.ps1, 4_GPO_validate_gpos.ps1.' -ForegroundColor Cyan
    return
}

# 4. Confirm, then compile Base-Enforce.xml to C:\WDAC\Compiled\{PolicyID}.cip and archive a copy
#    Confirm-WdacChange prints the change in yellow and asks Y/N; -NoConfirm skips the question, a non-interactive session
#    without it stops here, before anything is compiled
. "$PSScriptRoot\WDAC-Confirm.ps1"
Confirm-WdacChange -NoConfirm:$NoConfirm -Action "ENFORCE $($Check.PolicyName) v$Version on $($env:COMPUTERNAME)" -Detail @(
    "Policy $PolicyGuid replaces the audit policy now (CiTool --update-policy, no reboot).",
    'From then on every file the policy does not allow is BLOCKED (Event 3077).',
    'Answer Y only after the screening in Step 5 is clean and every required application has been tested.'
)
$CipFile = Join-Path 'C:\WDAC\Compiled' "$PolicyGuid.cip"
try { ConvertFrom-CIPolicy -XmlFilePath $EnforceXml -BinaryFilePath $CipFile -ErrorAction Stop }
catch { throw "STOP: Compiling $EnforceXml failed: $($_.Exception.Message) Run 3_1_validate_winevent_rules.ps1 on Events-Allow.xml, re-run script 4, then repeat Step 6. Nothing was deployed." }
if (-not (Test-Path -LiteralPath $CipFile)) { throw "STOP: Compile did not produce $CipFile." }
Copy-Item -LiteralPath $CipFile -Destination "C:\WDAC\Compiled\PAW-WDAC-Enforced_v$Version.cip" -Force -ErrorAction Stop
Copy-Item -LiteralPath $EnforceXml -Destination "C:\WDAC\Compiled\PAW-WDAC-Enforced_v$Version.xml" -Force -ErrorAction Stop   # the exact XML behind that .cip

# Print the SHA256 hash of the enforced .cip binary for your audit evidence
Get-FileHash -LiteralPath $CipFile -Algorithm SHA256 | Format-List

# 5. Apply the Enforced Policy live with CiTool.exe (no reboot required)
$CiOut = & "$env:SystemRoot\System32\CiTool.exe" --update-policy $CipFile -json
$CiOut
# Success needs exit code 0 and, when the JSON output parses, OperationResult 0
$CiOp = try { ($CiOut -join "`n" | ConvertFrom-Json).OperationResult } catch { $null }
if ($LASTEXITCODE -ne 0 -or ($null -ne $CiOp -and $CiOp -ne 0)) { throw "STOP: CiTool.exe --update-policy failed (exit code $LASTEXITCODE, OperationResult $CiOp). The policy was NOT applied." }
