<#
.SYNOPSIS
    Stamps the baseline audit policy (Base-Audit.xml) with its name and the next date-based version, compiles it,
    deploys it live with CiTool.exe and starts the audit window.

.DESCRIPTION
    Step 2 of the single-device flow: run after 0_1_validate_base_policy.ps1 passed, then verify with
    2_audit_policy_activation.ps1.

    Runs in Windows PowerShell 5.1 or PowerShell 7 (elevated). ConfigCI is a Windows PowerShell module: 5.1 loads it
    natively, PowerShell 7 through the Windows PowerShell compatibility layer. Policy XML is read with XmlDocument.Load /
    [IO.File]::ReadAllText, which decode UTF-8 without a BOM correctly in both editions.

    In order, it:
      1. Chooses the next YYYY.MM.DD.N version (WDAC-Version.ps1): today's date and counter, never lower than the version
         CiTool.exe reports for this policy GUID, the archived PAW-WDAC-*_v<version>.cip files in C:\WDAC\Compiled, or
         the GPO packages built on this device.
      2. Ensures option 18 is on and stamps C:\WDAC\Source\Base-Audit.xml with the name PAW-WDAC-Audit-Baseline, the ID label PAW-AUDIT-BASE-v1 and
         that version. The PolicyID GUID is kept (never -ResetPolicyID) and saved to C:\WDAC\Source\PolicyGuid.txt,
         which scripts 4 and 6 read.
      3. Shows PolicyType, PolicyID, BasePolicyID, VersionEx and the rule options for review. This script does not check
         the options itself; 0_1_validate_base_policy.ps1 does.
      4. Asks 'Continue? [Y/N]' (WDAC-Confirm.ps1). N stops before anything is compiled or deployed (Base-Audit.xml and
         PolicyGuid.txt are already written at that point).
      5. Compiles C:\WDAC\Compiled\{PolicyID}.cip and archives it, with the exact XML behind it, as
         PAW-WDAC-Audit-Baseline_v<version>.cip / .xml.
      6. Deploys it with CiTool.exe --update-policy (no reboot) and stops if the exit code or OperationResult is not 0.
      7. Writes the audit window start to C:\WDAC\Events\AuditRoundStart.txt. An existing file is first kept as
         AuditRoundStart.previous-<yyyyMMdd-HHmmss>.txt.

    -NoConfirm skips the prompt (the summary is still printed). In a non-interactive session without -NoConfirm the
    script stops before compiling. A failed check stops the script with a terminating 'STOP:' error.

.PARAMETER NoConfirm
    Deploys without the 'Continue? [Y/N]' prompt, for automation such as MECM or a scheduled task. Default: off (ask).

.EXAMPLE
    .\1_compile_and_deploy.ps1
    Stamps, shows the summary, asks Y/N, then compiles and deploys PAW-WDAC-Audit-Baseline in Audit mode.

.EXAMPLE
    .\1_compile_and_deploy.ps1 -NoConfirm
    Same, without the prompt (unattended run).

.OUTPUTS
    Console summary, CiTool.exe JSON output and status lines.

.NOTES
    File:      1_compile_and_deploy.ps1
    Step:      2 (Phase 2 - Baseline Audit Policy), after 0_1_validate_base_policy.ps1
    Authors:   dcodev1702
    Created:   2026-10-22
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated session (CiTool.exe --update-policy; the script does
               not check elevation), ConfigCI module, CiTool.exe, WDAC-Version.ps1 and WDAC-Confirm.ps1 in the same
               folder
    Repo:      https://github.com/dcodev1702/WDAC-Win11-PAW-STIG (standalone/scripts)

    After this script: reboot, then run every application the device needs (Step 3).

.LINK
    https://github.com/dcodev1702/WDAC-Win11-PAW-STIG/blob/main/standalone/README.md
#>


param(
    # Skip the Y/N confirmation before the policy is deployed (automation such as MECM); default: ask
    [switch]$NoConfirm
)

# ConfigCI: native in Windows PowerShell 5.1, through the compatibility layer in PowerShell 7 (once per session)
if (-not (Get-Module ConfigCI)) { if ($PSVersionTable.PSEdition -eq 'Core') { Import-Module ConfigCI -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction Stop } else { Import-Module ConfigCI -WarningAction SilentlyContinue -ErrorAction Stop } }

$BaseXml = 'C:\WDAC\Source\Base-Audit.xml'
if (-not (Test-Path -LiteralPath $BaseXml)) { throw "STOP: $BaseXml not found. Create it with the App Control Policy Wizard first (Step 1)." }

# 1. Choose the version - YYYY.MM.DD.N (today, counter restarts daily), never lower than any version already known for this
#    policy (WDAC-Version.ps1) - then stamp helpful Name, ID label, and VersionEx (NEVER use -ResetPolicyID!)
. "$PSScriptRoot\WDAC-Version.ps1"
$PreDoc = New-Object System.Xml.XmlDocument
$PreDoc.Load($BaseXml)
# Every version already known for this GUID: active in CiTool, archived .cip files of all three stages, GPO packages
$Known = @(Get-WdacActivePolicyVersion $PreDoc.SiPolicy.PolicyID) + @(Get-WdacVersionsFromArchive -Name 'PAW-WDAC-Audit-Baseline', 'PAW-WDAC-Audit-Merged', 'PAW-WDAC-Enforced') + @(Get-WdacVersionsFromGpoPackages $PreDoc.SiPolicy.PolicyID)
$Next = Get-WdacNextVersion -Known $Known
$Version = $Next.Versions[0]
Write-Host "Policy version $Version ($($Next.Basis); highest known: $($Next.Highest))" -ForegroundColor Cyan
if ($PreDoc.SiPolicy.Rules.Rule.Option -notcontains 'Disabled:Runtime FilePath Rule Protection') {
    Set-RuleOption -FilePath $BaseXml -Option 18 -ErrorAction Stop
}
Set-CIPolicyIdInfo -FilePath $BaseXml -PolicyName 'PAW-WDAC-Audit-Baseline' -PolicyId 'PAW-AUDIT-BASE-v1' -ErrorAction Stop
Set-CIPolicyVersion -FilePath $BaseXml -Version $Version -ErrorAction Stop

# 2. Read the PolicyID GUID and verify rule options in the XML
#    (XmlDocument.Load honors the file's own encoding; Get-Content in 5.1 would assume ANSI for BOM-less UTF-8 files)
$BaseDoc = New-Object System.Xml.XmlDocument
$BaseDoc.Load($BaseXml)
$PolicyGuid = $BaseDoc.SiPolicy.PolicyID
if (-not $PolicyGuid) { throw 'STOP: No PolicyID found. Base-Audit.xml must be created in Multiple Policy Format.' }
# The one GUID every later revision keeps; scripts 4 and 6 read it from this file
$PolicyGuid | Set-Content -LiteralPath 'C:\WDAC\Source\PolicyGuid.txt'

[pscustomobject]@{
    PolicyType   = $BaseDoc.SiPolicy.PolicyType
    PolicyID     = $BaseDoc.SiPolicy.PolicyID
    BasePolicyID = $BaseDoc.SiPolicy.BasePolicyID
    VersionEx    = $BaseDoc.SiPolicy.VersionEx
    RuleOptions  = ($BaseDoc.SiPolicy.Rules.Rule.Option -join ', ')
} | Format-List


# 3. Confirm, then compile Base-Audit.xml to C:\WDAC\Compiled\{PolicyID}.cip
. "$PSScriptRoot\WDAC-Confirm.ps1"
# Prints the change in yellow and waits for Y/N; stops the script (nothing compiled or deployed) unless confirmed
Confirm-WdacChange -NoConfirm:$NoConfirm -Action "deploy PAW-WDAC-Audit-Baseline v$Version in AUDIT mode on $($env:COMPUTERNAME)" -Detail @(
    "Policy $PolicyGuid is applied now with CiTool --update-policy (no reboot); it replaces any active version of the same policy.",
    'Option 18 is ON: verify FilePath allow-rule folders are writable only by trusted administrators.',
    'AUDIT mode blocks nothing: Event 3076 records each file the policy would block.'
)
$CipFile = Join-Path 'C:\WDAC\Compiled' "$PolicyGuid.cip"
ConvertFrom-CIPolicy -XmlFilePath $BaseXml -BinaryFilePath $CipFile -ErrorAction Stop
if (-not (Test-Path -LiteralPath $CipFile)) { throw "STOP: Compile did not produce $CipFile." }

# Save an archive copy of this version for our audit trail
Copy-Item -LiteralPath $CipFile -Destination "C:\WDAC\Compiled\PAW-WDAC-Audit-Baseline_v$Version.cip" -Force -ErrorAction Stop
Copy-Item -LiteralPath $BaseXml -Destination "C:\WDAC\Compiled\PAW-WDAC-Audit-Baseline_v$Version.xml" -Force -ErrorAction Stop   # the exact XML behind that .cip

# 4. Deploy the Baseline Audit Policy live with CiTool.exe (no reboot required)
$CiOut = & "$env:SystemRoot\System32\CiTool.exe" --update-policy $CipFile -json
$CiOut
# Success needs exit code 0 and, when the JSON can be parsed, OperationResult 0
$CiOp = try { ($CiOut -join "`n" | ConvertFrom-Json).OperationResult } catch { $null }
if ($LASTEXITCODE -ne 0 -or ($null -ne $CiOp -and $CiOp -ne 0)) { throw "STOP: CiTool.exe --update-policy failed (exit code $LASTEXITCODE, OperationResult $CiOp). The policy was NOT applied." }

# 5. Start the audit window: every Event ID 3076 from now on belongs to this round (3_capture_ciaudit_events.ps1 reads this file)
$AuditStartFile = 'C:\WDAC\Events\AuditRoundStart.txt'
New-Item -Path (Split-Path -Parent $AuditStartFile) -ItemType Directory -Force | Out-Null
if (Test-Path -LiteralPath $AuditStartFile) {
    $PreviousFile = Join-Path (Split-Path -Parent $AuditStartFile) "AuditRoundStart.previous-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
    Copy-Item -LiteralPath $AuditStartFile -Destination $PreviousFile -ErrorAction Stop
    Write-Warning "An earlier audit window start existed and was replaced. The old value was kept as $PreviousFile"
}
$AuditRoundStart = Get-Date
$AuditRoundStart.ToString('o') | Set-Content -LiteralPath $AuditStartFile -ErrorAction Stop
Write-Host "Audit window started at $($AuditRoundStart.ToString('o')). Reboot now, then run every application you need (Step 3)." -ForegroundColor Green
