<#
.SYNOPSIS
    Prepares this device for the App Control for Business (WDAC) flow and records its starting state: working folders,
    transcript, ConfigCI, STIG values, CodeIntegrity log size and managed-installer readiness.

.DESCRIPTION
    Step 0.3 - 0.4 of the single-device flow (base policy -> Audit -> capture events -> merge -> Enforce -> STIG check).
    Run it once, before the App Control Policy Wizard creates Base-Audit.xml (Step 1).

    Runs in Windows PowerShell 5.1 or PowerShell 7 (elevated). ConfigCI is a Windows PowerShell module: 5.1 loads it
    natively, PowerShell 7 through the Windows PowerShell compatibility layer. Policy XML is read with XmlDocument.Load /
    [IO.File]::ReadAllText, which decode UTF-8 without a BOM correctly in both editions.

    In order, it:
      1. Stops unless the session is elevated.
      2. Creates C:\WDAC\Source, C:\WDAC\Compiled, C:\WDAC\Events and C:\WDAC\Logs.
      3. Starts a transcript, C:\WDAC\Logs\WDAC-Manual-Run-<yyyyMMdd-HHmmss>.log (the script does not stop it).
      4. Loads ConfigCI and stops if CiTool.exe is missing (Windows 11 22H2+ / Server 2025).
      5. Shows the starting Win32_DeviceGuard values for V-243450 (kernel mode) and V-243451 (user mode) as
         0 (OFF), 1 (AUDIT) or 2 (ENFORCING), and the Smart App Control state.
      6. Shows whether a legacy SiPolicy.p7b exists (expect False) and the policies CiTool.exe reports.
      7. Raises the Microsoft-Windows-CodeIntegrity/Operational log to -CILogSizeMB with wevtutil.exe (never shrinks it).
      8. Reports managed-installer readiness (Option 13): MECM client (CcmExec), Intune Management Extension, the
         AppLocker ManagedInstaller rule collection, AppIDSvc and AppLockerFltr. Report only; nothing is configured.
      9. With -ExcludedAppPattern, lists the scheduled tasks and services of the block-test application.

    It changes only the folders, the transcript and the CodeIntegrity log size. It deploys no policy, so there is no
    Y/N prompt. A failed check stops the script with a terminating 'STOP:' error.

.PARAMETER CILogSizeMB
    Minimum size, in MB, of the CodeIntegrity/Operational event log. The Windows default (1 MB) holds only about 200
    events, so the 3076/3089 events of one audit window can overwrite each other before Step 4.1 exports them. The log is
    raised to this size when it is smaller and is never shrunk. Default: 100.

.PARAMETER ExcludedAppPattern
    Optional regular expression for the block-test application, an installed application you intend to keep BLOCKED
    (e.g. 'Mozilla|Firefox'). Its scheduled tasks and services are listed so you know which 3076 rows to leave out in the
    Wizard (Step 4.2). Default: '' (the check is skipped).

.EXAMPLE
    .\0_pre-flight.ps1
    Runs every check with the default 100 MB CodeIntegrity log size and no block-test application.

.EXAMPLE
    .\0_pre-flight.ps1 -ExcludedAppPattern 'Mozilla|Firefox'
    Also lists the scheduled tasks and services of the block-test application (Firefox in this example).

.EXAMPLE
    .\0_pre-flight.ps1 -CILogSizeMB 200
    Raises the CodeIntegrity log to at least 200 MB.

.OUTPUTS
    Formatted console output only (STIG values, CiTool policies, managed-installer state); the transcript in C:\WDAC\Logs.

.NOTES
    File:      0_pre-flight.ps1
    Step:      0.3 - 0.4 (Phase 1 - Prepare), before the Wizard creates Base-Audit.xml (Step 1)
    Authors:   dcodev1702
    Created:   2026-10-22
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated session, ConfigCI module, CiTool.exe, wevtutil.exe
    Repo:      https://github.com/dcodev1702/WDAC-Win11-PAW-STIG (standalone/scripts)

    After this script: install every application the device needs and finish its first-run setup now, before Step 2
    starts the audit window. Do not launch the block-test application.

.LINK
    https://github.com/dcodev1702/WDAC-Win11-PAW-STIG/blob/main/standalone/README.md
#>


param(
    # Minimum size of the CodeIntegrity/Operational log. The Windows default (1 MB) holds only ~200 events, so 3076/3089 pairs
    # from one audit window can overwrite each other before Step 4.1 exports them. The log is only ever raised, never shrunk.
    [int]$CILogSizeMB = 100,
    # Optional: regex for the application you intend to keep BLOCKED (e.g. 'Mozilla|Firefox'). Its scheduled tasks and services
    # are listed so you know which 3076 rows to leave out in the Wizard (Step 4.2). Leave empty to skip.
    [string]$ExcludedAppPattern = ''
)

# 1. Verify this session is running as Administrator
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $IsAdmin) { throw 'STOP: Open PowerShell 7 or Windows PowerShell 5.1 with "Run as Administrator".' }

# 2. Create the clean directory structure
$Folders = @(
    'C:\WDAC\Source',
    'C:\WDAC\Compiled',
    'C:\WDAC\Events',
    'C:\WDAC\Logs'
)
# -Force keeps folders that already exist, so the script can be re-run
New-Item -Path $Folders -ItemType Directory -Force -ErrorAction Stop | Out-Null

# 3. Start an audit log transcript of all commands and outputs
Start-Transcript -Path "C:\WDAC\Logs\WDAC-Manual-Run-$(Get-Date -Format 'yyyyMMdd-HHmmss').log" -Append

# 4. Import ConfigCI (native in 5.1, compatibility layer in PowerShell 7) and confirm CiTool.exe exists (Windows 11 22H2+ / Server 2025)
if (-not (Get-Module ConfigCI)) { if ($PSVersionTable.PSEdition -eq 'Core') { Import-Module ConfigCI -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction Stop } else { Import-Module ConfigCI -WarningAction SilentlyContinue -ErrorAction Stop } }
Get-Command -Module ConfigCI
if (-not (Test-Path -LiteralPath "$env:SystemRoot\System32\CiTool.exe")) { throw 'STOP: CiTool.exe was not found. Multiple-policy deployment requires Windows 11 22H2 or later.' }

# 5. Stage 0 STIG Check - record the starting values
#    A clean OS without App Control reports 0 / 0. Newer Windows 11 builds already load Microsoft platform policies
#    (Smart App Control evaluation, vulnerable driver blocklist) and can report 2 / 1 before you start. Both are fine:
#    the goal is 2 / 2 at the end, and every stage is recorded so the change is provable.
#    0 = OFF, 1 = AUDIT, 2 = ENFORCING (only 2 passes); 7_DISA_STIG_CHECK.ps1 shows which policies produce the values.
$CiMode = @{ 0 = 'OFF'; 1 = 'AUDIT'; 2 = 'ENFORCING' }
# Calculated properties print each value as "<number> (<meaning>) - <STIG finding>"
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
    Format-List @{ n = 'CodeIntegrityPolicyEnforcementStatus'; e = { '{0} ({1}) - V-243450' -f $_.CodeIntegrityPolicyEnforcementStatus, $CiMode[[int]$_.CodeIntegrityPolicyEnforcementStatus] } },
                @{ n = 'UsermodeCodeIntegrityPolicyEnforcementStatus'; e = { '{0} ({1}) - V-243451' -f $_.UsermodeCodeIntegrityPolicyEnforcementStatus, $CiMode[[int]$_.UsermodeCodeIntegrityPolicyEnforcementStatus] } }

# Smart App Control state (VerifiedAndReputablePolicyState): 0 = Off, 1 = On, 2 = Evaluation; a missing value is 'Not reported'
$SacState = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState
$SacText = switch ($SacState) { 0 { 'Off' } 1 { 'On' } 2 { 'Evaluation (audit-mode UMCI - can explain a starting UMCI value of 1)' } default { 'Not reported' } }
Write-Host "Smart App Control: $SacText"

# 6. Confirm no legacy single-policy SiPolicy.p7b exists (Expect: False)
Test-Path "$env:SystemRoot\System32\CodeIntegrity\SiPolicy.p7b"

# 7. List existing policies in CiTool - Expect ONLY built-in Microsoft Platform policies (IsSystemPolicy = true)
(& "$env:SystemRoot\System32\CiTool.exe" --list-policies -json | ConvertFrom-Json).Policies |
    Select-Object PolicyID, FriendlyName, IsSystemPolicy, IsEnforced, IsAuthorized |
    Format-Table -AutoSize

# 8. Make sure the CodeIntegrity log can hold a whole audit window
$CiLog = 'Microsoft-Windows-CodeIntegrity/Operational'
$CiLogInfo = Get-WinEvent -ListLog $CiLog -ErrorAction Stop
$WantedBytes = [int64]$CILogSizeMB * 1MB
if ($CiLogInfo.MaximumSizeInBytes -lt $WantedBytes) {
    # wevtutil sl (set-log) /ms: sets the maximum log size in bytes
    & wevtutil.exe sl $CiLog "/ms:$WantedBytes"
    if ($LASTEXITCODE -ne 0) { throw "STOP: wevtutil.exe could not resize $CiLog (exit code $LASTEXITCODE)." }
    Write-Host "CodeIntegrity log max size raised from $([math]::Round($CiLogInfo.MaximumSizeInBytes / 1MB, 1)) MB to $CILogSizeMB MB." -ForegroundColor Green
}
else { Write-Host "CodeIntegrity log max size is $([math]::Round($CiLogInfo.MaximumSizeInBytes / 1MB, 1)) MB (no change needed)." }

# 9. Managed installer readiness (Option 13 = Enabled:Managed Installer is ON in this guide)
#    Option 13 only takes effect once a managed installer (MECM or Intune) is designated through an AppLocker
#    ManagedInstaller rule collection and the AppLocker services run. This section only REPORTS the state.
# "<Status> / <StartType>" of a service, or 'Not installed'
function Get-ServiceState([string]$Name) {
    $Service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($Service) { "$($Service.Status) / $($Service.StartType)" } else { 'Not installed' }
}
# The effective AppLocker policy; its ManagedInstaller rule collection (if any) and the names of the rules in it
$AppLockerDoc = try { [xml](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop) } catch { $null }
$MiCollection = if ($AppLockerDoc) { @($AppLockerDoc.AppLockerPolicy.RuleCollection | Where-Object { $_.Type -eq 'ManagedInstaller' }) | Select-Object -First 1 }
$MiRules = if ($MiCollection) { @($MiCollection.ChildNodes | Where-Object { $_.NodeType -eq 'Element' } | ForEach-Object { $_.GetAttribute('Name') }) } else { @() }
# AppLockerFltr is a driver: read its state and start mode from Win32_SystemDriver
$Filter = Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='AppLockerFltr'" -ErrorAction SilentlyContinue
[pscustomobject]@{
    MecmClient_CcmExec           = Get-ServiceState 'CcmExec'
    IntuneManagementExtension    = Get-ServiceState 'IntuneManagementExtension'
    AppLockerManagedInstaller    = $(if ($MiCollection) { "Present ($($MiCollection.EnforcementMode)): $($MiRules -join '; ')" } else { 'Not configured' })
    ApplicationIdentity_AppIDSvc = Get-ServiceState 'AppIDSvc'
    AppLockerFltr                = $(if ($Filter) { "$($Filter.State) / $($Filter.StartMode)" } else { 'Not installed' })
} | Format-List
if (-not $MiCollection) {
    Write-Host 'Managed installer is not configured yet. Option 13 stays ON in the policy but has no effect until MECM (CCMSetup.exe MANAGEDINSTALLER=1, or an MECM built-in audit-mode App Control policy) or Intune (Endpoint security > App Control for Business > Managed installer) is set up. See the README section "Managed Installer (MECM / Intune)".' -ForegroundColor Yellow
}

# 10. Optional: background components of the application you intend to keep BLOCKED
#     Scheduled tasks and services (for example a browser's background updater) can run during the audit window without
#     anyone launching the application and log 3076 events. Leave those rows out in the Wizard (Step 4.2).
if ($ExcludedAppPattern) {
    # Match the pattern against task path + name + action executable, and service name + display name + binary path
    $Tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { "$($_.TaskPath)$($_.TaskName) $($_.Actions.Execute)" -match $ExcludedAppPattern })
    $Services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue | Where-Object { "$($_.Name) $($_.DisplayName) $($_.PathName)" -match $ExcludedAppPattern })
    Write-Host "Background components matching '$ExcludedAppPattern': $($Tasks.Count) scheduled task(s), $($Services.Count) service(s)" -ForegroundColor Cyan
    $Tasks | ForEach-Object {
        $Info = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
        [pscustomobject]@{ Task = "$($_.TaskPath)$($_.TaskName)"; State = $_.State; NextRunTime = $Info.NextRunTime }
    } | Format-Table -AutoSize
    $Services | Select-Object Name, State, StartMode, PathName | Format-Table -AutoSize
}

# 11. Install every application you need on this PAW NOW (before any audit policy is loaded).
#     Do NOT launch any application you intend to keep blocked.
