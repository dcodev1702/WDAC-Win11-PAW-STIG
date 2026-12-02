<#
.SYNOPSIS
    Merges the base policy and the sanitized event rules (Events-Allow.xml) into Base-Audit-Merged.xml, keeps Audit Mode,
    deploys it live with CiTool.exe and starts the screening window.

.DESCRIPTION
    Step 5 (merge) of the single-device flow: run after 3_1_validate_winevent_rules.ps1 passed. Afterwards reboot, run
    every application again and screen with 5_audit_merged_events.ps1.

    Runs in Windows PowerShell 5.1 or PowerShell 7 (elevated). ConfigCI is a Windows PowerShell module: 5.1 loads it
    natively, PowerShell 7 through the Windows PowerShell compatibility layer. Policy XML is read with XmlDocument.Load /
    [IO.File]::ReadAllText, which decode UTF-8 without a BOM correctly in both editions.

    In order, it:
      1. Checks the inputs: -BaseXml, C:\WDAC\Source\Events-Allow.xml and C:\WDAC\Source\PolicyGuid.txt must exist;
         -BaseXml must be base policy <GUID from PolicyGuid.txt> (PolicyID and BasePolicyID) and must not be
         Base-Audit-Merged.xml itself.
      2. Merges -BaseXml (FIRST) and Events-Allow.xml (SECOND) with Merge-CIPolicy into
         C:\WDAC\Source\Base-Audit-Merged.xml. The first file's policy ID and name are kept; the rule options of both
         files are unioned, which step 4 cleans up.
      3. Adds a FilePath allow rule for each -AdditionalFolderRules entry, skipping (with a warning) a folder that does
         not exist or that an identity other than SYSTEM, Administrators, TrustedInstaller or CREATOR OWNER can write to.
      4. Turns options 0, 2, 3 (Audit Mode), 6, 9, 10, 11, 13, 16 and 17 ON and deletes options 14, 15, 18, 19 and 20.
         Audit Mode is switched back ON when the base was the enforced Base-Enforce.xml.
      5. Stamps the name PAW-WDAC-Audit-Merged, the ID label PAW-AUDIT-MERGED-v2 and the next YYYY.MM.DD.N version
         (WDAC-Version.ps1): above the base XML's version, the version CiTool.exe reports, the archived
         PAW-WDAC-*_v<version>.cip files and this device's GPO packages. The PolicyID GUID is kept.
      6. Gate before compiling: no FileAttrib rule without an identifying attribute; the GUID is unchanged; Audit Mode,
         Allow Supplemental Policies and Boot Audit On Failure are ON; -ExcludedAppPattern does not match the XML.
      7. Asks 'Continue? [Y/N]' (WDAC-Confirm.ps1). N stops before anything is compiled or deployed
         (Base-Audit-Merged.xml is already written at that point).
      8. Compiles C:\WDAC\Compiled\{PolicyID}.cip, archives it with its exact XML as PAW-WDAC-Audit-Merged_v<version>.cip
         / .xml, deploys it with CiTool.exe --update-policy (no reboot) and stops if the exit code or OperationResult is
         not 0.
      9. Writes the screening window start to C:\WDAC\Events\ScreenStart.txt (read by 5_audit_merged_events.ps1), then
         shows the STIG values and the non-system policies CiTool.exe reports.

    -NoConfirm skips the prompt (the summary is still printed). In a non-interactive session without -NoConfirm the
    script stops before compiling. A failed check stops the script with a terminating 'STOP:' error.

.PARAMETER BaseXml
    The base policy the event rules are merged INTO (first in the merge). Default: C:\WDAC\Source\Base-Audit.xml (the
    first round). In a later round, when the policy is already enforced or deployed by GPO, pass the current reference
    policy C:\WDAC\Source\Base-Enforce.xml: it holds every rule added since the baseline. It must carry the GUID in
    PolicyGuid.txt and cannot be Base-Audit-Merged.xml or empty.

.PARAMETER AdditionalFolderRules
    Optional admin-writable-only folders to allow with a FilePath rule, each written with a trailing '\*', e.g.
    'C:\Program Files\MyApp\*' (the ACL check reads the parent of the value, i.e. the folder itself). A folder that does
    not exist, or that standard users can write to, is skipped with a warning, because runtime FilePath rule protection
    would ignore the rule. Default: @() (none).

.PARAMETER ExcludedAppPattern
    Optional regular expression for an application that must NOT be allowed by this policy, such as the block-test
    application (e.g. 'Mozilla|Firefox'). The script stops before compiling if it matches the merged policy XML text.
    Default: '' (the check is skipped).

.PARAMETER NoConfirm
    Deploys without the 'Continue? [Y/N]' prompt, for automation such as MECM or a scheduled task. Default: off (ask).

.EXAMPLE
    .\4_merge_audit_base_and_events_policies.ps1 -ExcludedAppPattern 'Mozilla|Firefox'
    First round: merges Base-Audit.xml + Events-Allow.xml, checks that Firefox is not allowed, asks Y/N and deploys.

.EXAMPLE
    .\4_merge_audit_base_and_events_policies.ps1 -ExcludedAppPattern 'Mozilla|Firefox' -AdditionalFolderRules 'C:\Program Files\MyApp\*'
    Same, plus a FilePath allow rule for an admin-only application folder.

.EXAMPLE
    .\4_merge_audit_base_and_events_policies.ps1 -BaseXml C:\WDAC\Source\Base-Enforce.xml -NoConfirm
    A later round (README section 11, Option D): merges into the current reference policy and deploys without a prompt.

.OUTPUTS
    Console verification list, CiTool.exe JSON output, STIG values and the CiTool policy inventory.

.NOTES
    File:      4_merge_audit_base_and_events_policies.ps1
    Step:      5 (Phase 4 - Merge and Screen), after 3_1_validate_winevent_rules.ps1, before 5_audit_merged_events.ps1
    Authors:   dcodev1702
    Created:   2026-10-22
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated session (CiTool.exe --update-policy; the script does
               not check elevation), ConfigCI module, CiTool.exe, WDAC-Version.ps1 and WDAC-Confirm.ps1 in the same
               folder
    Repo:      https://github.com/dcodev1702/WDAC-Win11-PAW-STIG (standalone/scripts)

.LINK
    https://github.com/dcodev1702/WDAC-Win11-PAW-STIG/blob/main/standalone/README.md
#>


param(
    # Base policy the event rules are merged INTO. Round 1 (default): the Wizard baseline Base-Audit.xml. A later round (adding
    # applications to a policy that is already enforced or deployed by GPO): the current reference policy,
    # C:\WDAC\Source\Base-Enforce.xml - it holds every rule added since the baseline. Audit Mode is switched back ON below.
    [ValidateNotNullOrEmpty()][string]$BaseXml = 'C:\WDAC\Source\Base-Audit.xml',
    # Optional: admin-writable-only folders to allow with a FilePath rule, e.g. 'C:\Program Files\MyApp\*'.
    # A folder that does not exist on this machine is skipped with a warning; a folder standard users can write to is
    # skipped too (runtime FilePath rule protection would ignore the rule).
    [string[]]$AdditionalFolderRules = @(),
    # Optional: regex for an application that must NOT be allowed by this policy, e.g. 'MyBlockedApp' (empty = skip the check)
    [string]$ExcludedAppPattern = '',
    # Skip the Y/N confirmation before the policy is deployed (automation such as MECM); default: ask
    [switch]$NoConfirm
)

$EventsXml      = 'C:\WDAC\Source\Events-Allow.xml'
$MergedXml      = 'C:\WDAC\Source\Base-Audit-Merged.xml'
$PolicyGuidFile = 'C:\WDAC\Source\PolicyGuid.txt'

# ConfigCI: native in Windows PowerShell 5.1, through the compatibility layer in PowerShell 7 (once per session)
if (-not (Get-Module ConfigCI)) { if ($PSVersionTable.PSEdition -eq 'Core') { Import-Module ConfigCI -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction Stop } else { Import-Module ConfigCI -WarningAction SilentlyContinue -ErrorAction Stop } }

foreach ($RequiredFile in $BaseXml, $EventsXml, $PolicyGuidFile) {
    if (-not (Test-Path -LiteralPath $RequiredFile)) { throw "STOP: Required file not found: $RequiredFile" }
}
# The one GUID every revision keeps (written by 1_compile_and_deploy.ps1)
$PolicyGuid = (Get-Content -LiteralPath $PolicyGuidFile -Raw).Trim()

# The base must be THIS policy (same GUID as PolicyGuid.txt, a base policy) and must not be this script's own output
#    (a full path, so a relative -BaseXml is compared with $MergedXml correctly)
$BaseXml = (Resolve-Path -LiteralPath $BaseXml).Path
if ($BaseXml -ieq $MergedXml) { throw "STOP: -BaseXml cannot be $MergedXml (this script overwrites it). Pass C:\WDAC\Source\Base-Enforce.xml, or a copy of the file." }
$BaseDoc = New-Object System.Xml.XmlDocument
try { $BaseDoc.Load($BaseXml) } catch { throw "STOP: $BaseXml is not a readable policy XML: $($_.Exception.Message)" }
if ($BaseDoc.SiPolicy.PolicyID -ine $PolicyGuid -or $BaseDoc.SiPolicy.BasePolicyID -ine $PolicyGuid) { throw "STOP: $BaseXml is not base policy $PolicyGuid from PolicyGuid.txt (PolicyID $($BaseDoc.SiPolicy.PolicyID), BasePolicyID $($BaseDoc.SiPolicy.BasePolicyID))." }
Write-Host ("Merging into base: {0} ({1} v{2}, Audit Mode {3})" -f $BaseXml, ($BaseDoc.SiPolicy.Settings.Setting | Where-Object { $_.ValueName -eq 'Name' }).Value.String, $BaseDoc.SiPolicy.VersionEx, $(if (@($BaseDoc.SiPolicy.Rules.Rule.Option) -contains 'Enabled:Audit Mode') { 'ON' } else { 'OFF - switched back ON below' })) -ForegroundColor Cyan

# 1. Merge the base ($BaseXml, FIRST!) and Events-Allow.xml (SECOND)
try { Merge-CIPolicy -PolicyPaths $BaseXml, $EventsXml -OutputFilePath $MergedXml -ErrorAction Stop | Out-Null }
catch { throw "STOP: Merge-CIPolicy failed: $($_.Exception.Message) Run 3_1_validate_winevent_rules.ps1 on Events-Allow.xml (Step 4.3), then re-run this script." }

# 2. Optional: add FilePath allow rules for the admin-protected folders listed in $AdditionalFolderRules
foreach ($Folder in $AdditionalFolderRules) {
    # 'C:\Program Files\MyApp\*' -> 'C:\Program Files\MyApp': the folder whose existence and ACL are checked
    $FolderPath = Split-Path $Folder -Parent
    if (-not (Test-Path -LiteralPath $FolderPath)) {
        Write-Warning "Skipping FilePath rule - folder not found: $Folder"
        continue
    }
    # User-writable = an Allow ACE with write rights for anyone but SYSTEM, Administrators, TrustedInstaller or CREATOR
    # OWNER. Generic rights can appear as raw numbers: 268435456 = GENERIC_ALL, 1073741824 = GENERIC_WRITE.
    $UserWrite = @((Get-Acl -LiteralPath $FolderPath).Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and "$($_.FileSystemRights)" -match 'Write|Modify|FullControl|CreateFiles|AppendData|268435456|1073741824' -and
        "$($_.IdentityReference)" -notmatch 'SYSTEM|Administrators|TrustedInstaller|CREATOR OWNER'
    })
    if ($UserWrite.Count -gt 0) {
        Write-Warning "Skipping FilePath rule - $FolderPath is writable by $((@($UserWrite.IdentityReference) | Select-Object -Unique) -join ', '). Runtime FilePath rule protection would ignore it; allow that application with Publisher or Hash rules instead."
        continue
    }
    Write-Host "Adding admin-protected FilePath rule: $Folder" -ForegroundColor Cyan
    # Merge the new rule into a .tmp copy, then move it over Base-Audit-Merged.xml. Windows PowerShell 5.1 runs it here;
    # PowerShell 7 runs it in a nested powershell.exe, because ConfigCI rule objects don't survive the compatibility layer.
    # The paths go in as ARGUMENTS of a script block (PowerShell encodes both), never as command text, so a folder name
    # with a quote or a $ cannot break or change the command; the nested session's exit code is checked.
    if ($PSVersionTable.PSEdition -eq 'Core') {
        powershell.exe -NoProfile -Command {
            param([string]$RulePath, [string]$PolicyXml)
            $ErrorActionPreference = 'Stop'
            Import-Module ConfigCI
            $Rule = New-CIPolicyRule -FilePathRule $RulePath
            Merge-CIPolicy -PolicyPaths $PolicyXml -Rules $Rule -OutputFilePath "$PolicyXml.tmp" | Out-Null
            Move-Item -LiteralPath "$PolicyXml.tmp" -Destination $PolicyXml -Force
        } -args $Folder, $MergedXml
        if ($LASTEXITCODE -ne 0) { throw "STOP: Failed to add the FilePath rule for $Folder" }
    }
    else {
        $Rule = New-CIPolicyRule -FilePathRule $Folder -ErrorAction Stop
        Merge-CIPolicy -PolicyPaths $MergedXml -Rules $Rule -OutputFilePath "$MergedXml.tmp" -ErrorAction Stop | Out-Null
        Move-Item -LiteralPath "$MergedXml.tmp" -Destination $MergedXml -Force -ErrorAction Stop
    }
}

# 3. Clean up any extra rule options unioned from Events-Allow.xml and ensure Audit options remain set
#    Ensure REQUIRED options are ON:
#      0 = Enabled:UMCI
#      2 = Required:WHQL
#      3 = Enabled:Audit Mode
#      6 = Enabled:Unsigned System Integrity Policy
#      9 = Enabled:Advanced Boot Options Menu
#     10 = Enabled:Boot Audit On Failure
#     11 = Disabled:Script Enforcement
#     13 = Enabled:Managed Installer (MECM / Intune is the managed installer in this environment)
#     16 = Enabled:Update Policy No Reboot
#     17 = Enabled:Allow Supplemental Policies
foreach ($OptOn in @(0, 2, 3, 6, 9, 10, 11, 13, 16, 17)) {
    Set-RuleOption -FilePath $MergedXml -Option $OptOn -ErrorAction Stop
}
#    Ensure UNWANTED options (often leaked by Wizard event policies) are OFF:
#     14 = Enabled:Intelligent Security Graph Authorization
#     15 = Enabled:Invalidate EAs on Reboot
#     18 = Disabled:Runtime FilePath Rule Protection - removed only when the BASE doesn't have it (an event policy can
#          leak it in); a base that has it (the shared kit, on purpose) keeps it
#     19 = Enabled:Dynamic Code Security
#     20 = Enabled:Revoked Expired As Unsigned
$Keep18 = @($BaseDoc.SiPolicy.Rules.Rule.Option) -contains 'Disabled:Runtime FilePath Rule Protection'
foreach ($OptOff in @(@(14, 15, 18, 19, 20) | Where-Object { -not ($_ -eq 18 -and $Keep18) })) {
    Set-RuleOption -FilePath $MergedXml -Option $OptOff -Delete -ErrorAction Stop
}

# 4. Stamp helpful PolicyName, PolicyId, and the next version - YYYY.MM.DD.N, higher than the base, anything active, earlier
#    archives and this device's GPO packages (WDAC-Version.ps1) - DO NOT use -ResetPolicyID!
. "$PSScriptRoot\WDAC-Version.ps1"
#    The base XML's own version is included, so the merged policy is always newer than the base it came from
$Known = @(Get-WdacActivePolicyVersion $PolicyGuid) + @(Get-WdacVersionsFromXml $BaseXml) + @(Get-WdacVersionsFromArchive -Name 'PAW-WDAC-Audit-Baseline', 'PAW-WDAC-Audit-Merged', 'PAW-WDAC-Enforced') + @(Get-WdacVersionsFromGpoPackages $PolicyGuid)
$Next = Get-WdacNextVersion -Known $Known
$Version = $Next.Versions[0]
Write-Host "Policy version $Version ($($Next.Basis); highest known: $($Next.Highest))" -ForegroundColor Cyan
Set-CIPolicyIdInfo -FilePath $MergedXml -PolicyName 'PAW-WDAC-Audit-Merged' -PolicyId 'PAW-AUDIT-MERGED-v2' -ErrorAction Stop
Set-CIPolicyVersion -FilePath $MergedXml -Version $Version -ErrorAction Stop

# 5. Verify the merged policy BEFORE compiling
#    (XmlDocument.Load honors the file's own encoding; Get-Content in 5.1 would assume ANSI for BOM-less UTF-8 files)
$MergedDoc = New-Object System.Xml.XmlDocument
$MergedDoc.Load($MergedXml)

#    5a. ConvertFrom-CIPolicy rejects any FileAttrib rule that has no name/hash/path attribute (typically a Wizard FilePublisher
#        rule for a file without version info) with: "There is invalid file rule with ID ID_FILEATTRIB_..."
$BadAttribs = @($MergedDoc.SiPolicy.FileRules.FileAttrib | Where-Object {
    -not ($_.HasAttribute('FileName') -or $_.HasAttribute('InternalName') -or $_.HasAttribute('FileDescription') -or
          $_.HasAttribute('ProductName') -or $_.HasAttribute('PackageFamilyName') -or $_.HasAttribute('Hash') -or $_.HasAttribute('FilePath'))
})
if ($BadAttribs.Count -gt 0) {
    foreach ($Bad in $BadAttribs) {
        $Signers = @($MergedDoc.SiPolicy.Signers.Signer | Where-Object { $_.FileAttribRef.RuleID -contains $Bad.ID } | ForEach-Object { "$($_.Name) [$($_.ID)]" })
        Write-Host "Invalid FileAttrib rule: $($Bad.ID)  (used by signer: $($Signers -join ', '))" -ForegroundColor Red
        Write-Host "    $($Bad.OuterXml)" -ForegroundColor DarkYellow
    }
    throw "STOP: $($BadAttribs.Count) FileAttrib rule(s) above cannot be compiled. Run 3_1_validate_winevent_rules.ps1 on Events-Allow.xml (or re-add those files as Publisher or Hash rules in the Wizard), then re-run this script."
}

#    5b. PolicyID GUID is unchanged, Audit Mode is still ON, and the optional excluded application is not present
#        (the checks below also require Allow Supplemental Policies and Boot Audit On Failure ON)
$HasExcludedApp = $false
#        The pattern is matched against the whole XML text (names, paths, publishers, friendly names)
if ($ExcludedAppPattern) { $HasExcludedApp = [IO.File]::ReadAllText($MergedXml) -match $ExcludedAppPattern }
$Opts = $MergedDoc.SiPolicy.Rules.Rule.Option

$Check = [pscustomobject]@{
    PolicyName          = ($MergedDoc.SiPolicy.Settings.Setting | Where-Object ValueName -eq 'Name').Value.String
    PolicyIdLabel       = ($MergedDoc.SiPolicy.Settings.Setting | Where-Object ValueName -eq 'Id').Value.String
    PolicyID_GUID       = $MergedDoc.SiPolicy.PolicyID
    MatchesBaseline     = ($MergedDoc.SiPolicy.PolicyID -ieq $PolicyGuid)
    VersionEx           = $MergedDoc.SiPolicy.VersionEx
    AuditModeOn         = ($Opts -contains 'Enabled:Audit Mode')
    SupplementalOn      = ($Opts -contains 'Enabled:Allow Supplemental Policies')
    BootAuditOn         = ($Opts -contains 'Enabled:Boot Audit On Failure')
    ExcludedAppInPolicy = $HasExcludedApp
}
$Check | Format-List

if (-not ($Check.MatchesBaseline -and $Check.AuditModeOn -and $Check.SupplementalOn -and $Check.BootAuditOn -and -not $Check.ExcludedAppInPolicy)) {
    throw 'STOP: Merged policy verification failed! Review the values above (MatchesBaseline/AuditModeOn/SupplementalOn/BootAuditOn must be True; ExcludedAppInPolicy must be False).'
}


# 6. Confirm, then compile Base-Audit-Merged.xml to C:\WDAC\Compiled\{PolicyID}.cip and archive a copy
. "$PSScriptRoot\WDAC-Confirm.ps1"
# Prints the change in yellow and waits for Y/N; stops the script (nothing compiled or deployed) unless confirmed
Confirm-WdacChange -NoConfirm:$NoConfirm -Action "deploy $($Check.PolicyName) v$Version in AUDIT mode on $($env:COMPUTERNAME)" -Detail @(
    "Policy $PolicyGuid replaces the active audit policy now (CiTool --update-policy, no reboot).",
    'AUDIT mode blocks nothing: Event 3076 records each file the merged rules still miss.'
)
$CipFile = Join-Path 'C:\WDAC\Compiled' "$PolicyGuid.cip"
try { ConvertFrom-CIPolicy -XmlFilePath $MergedXml -BinaryFilePath $CipFile -ErrorAction Stop }
catch { throw "STOP: Compiling $MergedXml failed: $($_.Exception.Message) Run 3_1_validate_winevent_rules.ps1 on Events-Allow.xml (Step 4.3), then re-run this script. Nothing was deployed." }
if (-not (Test-Path -LiteralPath $CipFile)) { throw "STOP: Compile did not produce $CipFile." }
Copy-Item -LiteralPath $CipFile -Destination "C:\WDAC\Compiled\PAW-WDAC-Audit-Merged_v$Version.cip" -Force -ErrorAction Stop
Copy-Item -LiteralPath $MergedXml -Destination "C:\WDAC\Compiled\PAW-WDAC-Audit-Merged_v$Version.xml" -Force -ErrorAction Stop   # the exact XML behind that .cip

# 7. Apply the updated Merged Audit Policy live with CiTool.exe
$CiOut = & "$env:SystemRoot\System32\CiTool.exe" --update-policy $CipFile -json
$CiOut
# Success needs exit code 0 and, when the JSON can be parsed, OperationResult 0
$CiOp = try { ($CiOut -join "`n" | ConvertFrom-Json).OperationResult } catch { $null }
if ($LASTEXITCODE -ne 0 -or ($null -ne $CiOp -and $CiOp -ne 0)) { throw "STOP: CiTool.exe --update-policy failed (exit code $LASTEXITCODE, OperationResult $CiOp). The policy was NOT applied." }

# 8. Start the screening window: every Event ID 3076 from now on is a gap in the merged rules (5_audit_merged_events.ps1 reads this file)
$ScreenStartFile = 'C:\WDAC\Events\ScreenStart.txt'
New-Item -Path (Split-Path -Parent $ScreenStartFile) -ItemType Directory -Force | Out-Null
$ScreenStart = Get-Date
$ScreenStart.ToString('o') | Set-Content -LiteralPath $ScreenStartFile -ErrorAction Stop

# 9. Confirm STIG status is still Audit Mode (UMCI 1; KMCI 1, or 2 if platform policies enforce kernel mode) and
#    FriendlyName updated to PAW-WDAC-Audit-Merged
#    0 = OFF, 1 = AUDIT, 2 = ENFORCING (only 2 passes); 7_DISA_STIG_CHECK.ps1 shows which policies produce the values.
$CiMode = @{ 0 = 'OFF'; 1 = 'AUDIT'; 2 = 'ENFORCING' }
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
    Format-List @{ n = 'CodeIntegrityPolicyEnforcementStatus'; e = { '{0} ({1}) - V-243450' -f $_.CodeIntegrityPolicyEnforcementStatus, $CiMode[[int]$_.CodeIntegrityPolicyEnforcementStatus] } },
                @{ n = 'UsermodeCodeIntegrityPolicyEnforcementStatus'; e = { '{0} ({1}) - V-243451' -f $_.UsermodeCodeIntegrityPolicyEnforcementStatus, $CiMode[[int]$_.UsermodeCodeIntegrityPolicyEnforcementStatus] } }

(& "$env:SystemRoot\System32\CiTool.exe" --list-policies -json | ConvertFrom-Json).Policies |
    Where-Object { -not $_.IsSystemPolicy } |
    Format-List PolicyID, FriendlyName, Version, VersionString, IsEnforced, IsAuthorized

Write-Host "Screening window started at $($ScreenStart.ToString('o')). Reboot now, run every application you need, then run 5_audit_merged_events.ps1." -ForegroundColor Yellow
