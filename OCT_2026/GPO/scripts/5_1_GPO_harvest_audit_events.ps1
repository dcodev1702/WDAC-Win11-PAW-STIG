<#
.SYNOPSIS
    Step 5_1: screens the audit events (3076) of the published Audit package on the reference PAW - files still to
    allow become rules in Base-Audit-Merged.xml; when nothing is left (CLEAN) it writes Base-Enforce.xml.

.DESCRIPTION
    Sits between Audit and Enforce and replaces the App Control Wizard's conversion of audit events into rules. Run it
    on the REFERENCE device (a PAW in the target OU that runs the published Audit package), after a reboot and after
    every application has been used.

    Gates - STOP, nothing written: an invalid -ExcludedAppPattern regex, a -StartTime in the future, a missing
    -BaseXml or worker script, no Audit package published in the Audit GPO, a <WdacRoot>\Source\PolicyGuid.txt that
    names another policy, this device not running exactly the published Audit version, a -BaseXml of another policy,
    or no merge base (the package's XML is not on this device and no -BaseXml was given).
    Warnings: the Audit link is not enabled, no reboot since the Audit version was activated (Event 3099), or the
    CodeIntegrity log is below CILogSizeMB or has wrapped past the window start (events may be missing).

    It reads ONLY the 3076 events of the published Audit package (PolicyGUID + PolicyID 'GPO-AUDIT-<version>') in the
    window, joins them to their 3089 signature records, de-conflicts them (one entry per file, kernel vs user
    scenario, deny-rule hits, -ExcludedAppPattern exclusions) and then:
      files left to allow  -> prints the proposed rules and asks Y/N, builds the rules (-Level FilePublisher, -Fallback
                              Hash by default: from the file on disk with WDAC-Harvest-Worker.ps1 in Windows PowerShell
                              5.1, else hash rules from the event), merges them into the Audit package's own policy,
                              proves the result and writes <WdacRoot>\Source\Base-Audit-Merged.xml (RULES BUILT).
                              Publish it as the next Audit version (1 -Mode Audit, 2, 4), reboot, use every app, and
                              run this step again.
      nothing left (CLEAN) -> asks Y/N and writes <WdacRoot>\Source\Base-Enforce.xml = the screened Audit policy with
                              Audit Mode OFF. Next: 1 -Mode Enforce, 2 -Mode Enforce, 4, 3 -Mode Enforce.
      -ReportOnly, or only files a deny rule blocks (GAPS) -> no policy file is written.
    AppLocker 'MSI and Script' events (8028 / 8039) of the policy are reported; no rules are built for them.

    Asks Y/N before it writes a policy file (-NoConfirm for automation; a non-interactive session without it stops).
    A policy file it replaces is kept in Harvest\<stamp>\backup\. It deploys nothing and changes no GPO.

    Evidence: <GpoRoot>\Harvest\<stamp>\ (harvest.json, harvest-evidence.csv/.md, work\, backup\) and, for a run that
    finished, <GpoRoot>\Harvest\latest.json (step 1 reads it for 'Audit before Enforce'). A -ReportOnly preview keeps only
    its own record and never replaces latest.json.

.PARAMETER Since
    Start of the event window when -StartTime is not given: LastBoot (default) or AuditActivation (the Event 3099
    that activated this Audit version on this device; the last boot when that event is no longer in the log).

.PARAMETER StartTime
    Explicit start of the event window; overrides -Since. Must not be in the future.

.PARAMETER Level
    Rule level for files on disk: FilePublisher (default), SignedVersion, Publisher or Hash.

.PARAMETER Fallback
    Level(s) ConfigCI uses when a file cannot be allowed at -Level; same values. Default: Hash.

.PARAMETER ExcludedAppPattern
    Regex for applications that must stay BLOCKED, matched against the file path, original file name, product name,
    publisher and process; matching files get no rule. Default: '' (none).

.PARAMETER BaseXml
    Optional merge base instead of the published Audit package's own XML; its PolicyID and BasePolicyID must be the
    published policy GUID. Default: '' (the XML behind the published package, when it is on this device with the
    SHA-256 recorded in the manifest).

.PARAMETER ReportOnly
    Read and report only: shows the plan and writes the evidence and the harvest record, but no policy file.

.PARAMETER NoConfirm
    Skip the Y/N confirmation before a policy file is written (automation). Default: ask.

.PARAMETER TargetOU
    Distinguished name of the target OU. Default: TargetOU in GPO-Settings.psd1, else the OU of this computer.
    Quote it when an OU name contains a space.

.PARAMETER AuditGpoName
    Name of the Audit GPO whose package is screened. Default: AuditGpoName in GPO-Settings.psd1, else
    '<OU name> - AppControl Audit'.

.PARAMETER EnforceGpoName
    Name of the Enforce GPO (resolved with the Audit name; the two must differ). Default: EnforceGpoName in
    GPO-Settings.psd1, else '<OU name> - AppControl Enforce'.

.EXAMPLE
    .\5_1_GPO_harvest_audit_events.ps1
    Screens the events since the last boot (default).

.EXAMPLE
    .\5_1_GPO_harvest_audit_events.ps1 -Since AuditActivation
    Screens the events since this Audit version was activated on this device.

.EXAMPLE
    .\5_1_GPO_harvest_audit_events.ps1 -StartTime '2026-12-01 08:00'
    Screens the events from an explicit start time.

.EXAMPLE
    .\5_1_GPO_harvest_audit_events.ps1 -ReportOnly
    Shows what it would do; writes no policy file.

.EXAMPLE
    .\5_1_GPO_harvest_audit_events.ps1 -ExcludedAppPattern 'Mozilla|Firefox'
    Builds no rule for these applications: they stay BLOCKED under Enforce.

.OUTPUTS
    <WdacRoot>\Source\Base-Audit-Merged.xml (RULES BUILT) or Base-Enforce.xml (CLEAN); the Harvest folder above;
    transcript and PASS / WARN / FAIL CSV in <GpoRoot>\Logs. Exit 1 on any STOP or FAIL.

.NOTES
    File:      5_1_GPO_harvest_audit_events.ps1
    Step:      5_1 of the GPO flow (screen the Audit events between Audit and Enforce)
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-12-01
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated, RSAT GroupPolicy and ActiveDirectory modules,
               ConfigCI (inbox), powershell.exe (Windows PowerShell 5.1) for the rule worker, CiTool.exe; helpers
               WDAC-GPO-Common.ps1, WDAC-Harvest.ps1 and WDAC-Harvest-Worker.ps1 in the same folder
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/GPO/scripts)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md
#>
param(
    # Start of the event window: the last boot (default) or the activation of the published Audit version on this device
    [ValidateSet('LastBoot', 'AuditActivation')][string]$Since = 'LastBoot',
    # Explicit start of the event window (overrides -Since)
    [datetime]$StartTime,
    # Rule level for files on disk, and the fallbacks when a file cannot be allowed at that level (FileName / FilePath are not offered:
    # a file-name rule matches in any folder, and a FilePath rule hangs on the folder's ACL - ignored on a user-writable folder, or,
    # with option 18 in the policy, honored there for anyone who can write a file to it)
    [ValidateSet('FilePublisher', 'SignedVersion', 'Publisher', 'Hash')][string]$Level = 'FilePublisher',
    [ValidateSet('FilePublisher', 'SignedVersion', 'Publisher', 'Hash')][string[]]$Fallback = @('Hash'),
    # Optional regex for applications that must stay BLOCKED (their events get no rule); empty = none
    [string]$ExcludedAppPattern = '',
    # Optional merge base instead of the published Audit package's own XML (same policy GUID)
    [string]$BaseXml = '',
    # Read and report only: no policy file is written
    [switch]$ReportOnly,
    # Skip the Y/N confirmation before a policy file is written (automation); default: ask
    [switch]$NoConfirm,
    [string[]]$TargetOU,
    [string]$AuditGpoName,
    [string]$EnforceGpoName
)

# Shared helpers + harvest helpers; Initialize-WdacGpo checks elevation, reads GPO-Settings.psd1, starts the transcript
. "$PSScriptRoot\WDAC-GPO-Common.ps1"
. "$PSScriptRoot\WDAC-Harvest.ps1"
$Cfg = Initialize-WdacGpo -ScriptName '5_1_GPO_harvest_audit_events' -Overrides @{ TargetOU = $TargetOU; AuditGpoName = $AuditGpoName; EnforceGpoName = $EnforceGpoName }
$R = New-WdacResults
# 1 until the harvest finishes, so any STOP exits 1
$Failed = 1
$HarvestDir = Join-Path $Cfg.HarvestRoot $Cfg.Stamp
# Record of a stopped run: saved in its own Harvest\<stamp> folder only, never as latest.json (the record step 1 reads)
$Stopped = [ordered]@{ Stamp = $Cfg.Stamp; Computer = $env:COMPUTERNAME; Result = 'Stopped'; Reason = '' }
try {
    # ---------------------------------------------------------------- inputs that need no domain
    # Fail fast on bad parameters, before any domain, event log or file access
    if ($ExcludedAppPattern) { try { [void][regex]::new($ExcludedAppPattern) } catch { throw "STOP: -ExcludedAppPattern is not a valid regular expression: $($_.Exception.Message). Nothing was read or written." } }
    if ($PSBoundParameters.ContainsKey('StartTime') -and $StartTime -gt (Get-Date)) { throw "STOP: -StartTime $StartTime is in the future. Nothing was read or written." }
    if ($BaseXml -and -not (Test-Path -LiteralPath $BaseXml -PathType Leaf)) { throw "STOP: -BaseXml $BaseXml not found. Nothing was read or written." }
    $Worker = Join-Path $PSScriptRoot 'WDAC-Harvest-Worker.ps1'
    if (-not (Test-Path -LiteralPath $Worker -PathType Leaf)) { throw "STOP: $Worker not found - copy the whole scripts folder. Nothing was read or written." }
    Import-WdacModule ConfigCI; Import-WdacModule GroupPolicy; Import-WdacModule ActiveDirectory

    # ---------------------------------------------------------------- the published Audit package (what the endpoints run)
    $Domain = Get-WdacDomainInfo
    $OU = Resolve-WdacTargetOU $Cfg $Domain
    $Pub = Get-WdacPublishedPackage $Cfg $Domain 'Audit'
    if (-not $Pub) { throw "STOP: no Audit package is published in '$($Cfg.AuditGpoName)' (from $($Cfg.GpoNameFrom.AuditGpoName)). Run 1_GPO_build_packages.ps1 -Mode Audit, 2_GPO_create_gpos.ps1 -Mode Audit and 3_GPO_set_mode.ps1 -Mode Audit first. Nothing was read or written." }
    $Guid = $Pub.Guid
    # PolicyID label step 1 stamped into the package: only events that carry it (and the GUID) belong to THIS Audit version
    $Label = if ($Pub.Manifest.PolicyIdLabel) { "$($Pub.Manifest.PolicyIdLabel)" } else { "GPO-AUDIT-$($Pub.Version)" }
    Add-WdacResult $R 'OK' 'Published Audit package' "'$($Cfg.AuditGpoName)': $($Pub.Base.Name) $Guid v$($Pub.Version), PolicyID label $Label, built $($Pub.Manifest.BuiltAt) on $($Pub.Manifest.BuiltOn)"
    # The kit in <WdacRoot>\Source must be the same policy: this step writes its result there
    $GuidFile = Join-Path $Cfg.SourceDir 'PolicyGuid.txt'
    if (Test-Path -LiteralPath $GuidFile) {
        $Local = (Get-Content -LiteralPath $GuidFile -Raw).Trim()
        if ($Local -ine $Guid) { throw "STOP: the published Audit package is policy $Guid, but $GuidFile says $Local - this device's Source folder belongs to another policy. Nothing was read or written." }
    }
    # A disabled or missing Audit link is only a WARN: what counts is the version this device runs (checked next)
    $Link = @((Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks | Where-Object { $_.DisplayName -eq $Cfg.AuditGpoName })
    Add-WdacResult $R $(if ($Link -and $Link[0].Enabled) { 'OK' } else { 'WARN' }) 'Audit link' $(if ($Link -and $Link[0].Enabled) { "ENABLED on $OU" } elseif ($Link) { "linked to $OU but DISABLED - the OU is not in Audit mode (3_GPO_set_mode.ps1 -Mode Audit)" } else { "not linked to $OU" })

    # ---------------------------------------------------------------- this device must run exactly that package
    # Versions of this GUID that CiTool reports here; @() so that one version, or none, still counts correctly
    $Active = @(Get-WdacActivePolicyVersion $Guid)
    if (@($Active | Where-Object { $_ -eq $Pub.Version }).Count -eq 0) {
        throw "STOP: this device does not run the published Audit package v$($Pub.Version) of $Guid (active: $(if ($Active) { ($Active | ForEach-Object { "v$_" }) -join ', ' } else { 'none' })). Its events would not be the package's. Run gpupdate /target:computer /force, wait ~2 minutes (5_GPO_validate_endpoint.ps1 shows the version), reboot, use every app, then run this step again. Nothing was read or written."
    }
    $DG = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
    Add-WdacResult $R 'OK' 'This device' "runs Audit v$($Pub.Version) ($Label); $(Format-WdacStig ([int]$DG.CodeIntegrityPolicyEnforcementStatus) ([int]$DG.UsermodeCodeIntegrityPolicyEnforcementStatus))"

    # ---------------------------------------------------------------- the event window
    $LastBoot = [datetime](Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime
    # Activation of THIS Audit version: the newest 3099 (of the last 500, newest first) with our GUID and PolicyID label
    $Activation = $null
    try {
        $G2 = $Guid.Trim('{}').ToLowerInvariant()
        foreach ($E in @(Get-WinEvent -FilterHashtable @{ LogName = $WdacCiLog; Id = 3099 } -MaxEvents 500 -ErrorAction Stop)) {
            $D = Get-WdacEventData $E
            if ("$($D['PolicyGUID'])".Trim('{}').ToLowerInvariant() -eq $G2 -and $D['PolicyIdBuffer'] -eq $Label) { $Activation = $E.TimeCreated; break }
        }
    }
    catch { if ("$($_.FullyQualifiedErrorId)" -notlike 'NoMatchingEventsFound*') { Add-WdacResult $R 'WARN' 'Activation event' "Event 3099 could not be read: $($_.Exception.Message)" } }
    # Window start: -StartTime, else -Since (AuditActivation falls back to the last boot when its 3099 is not in the log)
    $From = $Since
    if ($PSBoundParameters.ContainsKey('StartTime')) { $Start = $StartTime; $From = '-StartTime' }
    elseif ($Since -eq 'AuditActivation' -and $Activation) { $Start = $Activation }
    elseif ($Since -eq 'AuditActivation') { $Start = $LastBoot; $From = 'LastBoot (no activation event 3099 for this version in the log)'; Add-WdacResult $R 'WARN' 'Window' "no Event 3099 activated $Label in the CodeIntegrity log - using the last boot instead" }
    else { $Start = $LastBoot }
    # Without a reboot since activation, boot drivers, services and startup items never ran under this version (WARN)
    $Rebooted = (-not $Activation) -or ($LastBoot -gt $Activation)
    Add-WdacResult $R 'OK' 'Window' "events since $($Start.ToString('yyyy-MM-dd HH:mm:ss')) ($From); last boot $($LastBoot.ToString('yyyy-MM-dd HH:mm:ss')); $Label activated $(if ($Activation) { $Activation.ToString('yyyy-MM-dd HH:mm:ss') } else { '(not in the log)' })"
    if (-not $Rebooted) { Add-WdacResult $R 'WARN' 'Reboot since activation' "the device has not restarted since $Label was activated ($($Activation.ToString('yyyy-MM-dd HH:mm:ss'))): drivers, services and startup items have not loaded under it yet. Reboot, use every application, then run this step again." }
    else { Add-WdacResult $R 'OK' 'Reboot since activation' 'yes - boot drivers, services and startup items have loaded under this Audit version' }

    # ---------------------------------------------------------------- the log must hold the whole window
    # A log below CILogSizeMB, or whose oldest record is newer than the window start (wrapped), may have lost events: WARN
    $LogInfo = Get-WinEvent -ListLog $WdacCiLog -ErrorAction Stop
    $LogMB = [math]::Round($LogInfo.MaximumSizeInBytes / 1MB, 1)
    Add-WdacResult $R $(if ($LogInfo.MaximumSizeInBytes -ge $Cfg.CILogSizeMB * 1MB) { 'OK' } else { 'WARN' }) 'CodeIntegrity log size' "$LogMB MB, $($LogInfo.RecordCount) record(s), $($LogInfo.LogMode)$(if ($LogInfo.MaximumSizeInBytes -lt $Cfg.CILogSizeMB * 1MB) { " - below CILogSizeMB $($Cfg.CILogSizeMB) MB: older events are overwritten sooner. The published package's endpoint script raises it; republish if this persists." })"
    $Oldest = $null
    try { $Oldest = (Get-WinEvent -LogName $WdacCiLog -MaxEvents 1 -Oldest -ErrorAction Stop).TimeCreated } catch { }
    $Wrapped = [bool]($Oldest -and $Oldest -gt $Start)
    Add-WdacResult $R $(if ($Wrapped) { 'WARN' } else { 'OK' }) 'Log covers the window' $(if ($Wrapped) { "the oldest record is from $($Oldest.ToString('yyyy-MM-dd HH:mm:ss')), after the window start: events between $($Start.ToString('yyyy-MM-dd HH:mm:ss')) and then were OVERWRITTEN. Reboot, use every app, then run this step again." } else { "oldest record $(if ($Oldest) { $Oldest.ToString('yyyy-MM-dd HH:mm:ss') } else { '(empty log)' }) - nothing in the window was overwritten" })

    # ---------------------------------------------------------------- events (CodeIntegrity 3076 + 3089, AppLocker 8028 + 8039)
    # 'No events' (NoMatchingEventsFound) is an empty result; any other failure to read the CodeIntegrity log is a STOP
    $Records = @()
    try { $Records = @(Get-WinEvent -FilterHashtable @{ LogName = $WdacCiLog; Id = 3076, 3089; StartTime = $Start } -ErrorAction Stop) }
    catch { if ("$($_.FullyQualifiedErrorId)" -notlike 'NoMatchingEventsFound*') { throw "STOP: the CodeIntegrity log could not be read: $($_.Exception.Message). Nothing was written." } }
    # AppLocker 'MSI and Script' events are only reported (no rules), so a read failure there is a WARN
    $MsiRecords = @()
    if (Get-WinEvent -ListLog $WdacMsiLog -ErrorAction SilentlyContinue) {
        try { $MsiRecords = @(Get-WinEvent -FilterHashtable @{ LogName = $WdacMsiLog; Id = 8028, 8039; StartTime = $Start } -ErrorAction Stop) }
        catch { if ("$($_.FullyQualifiedErrorId)" -notlike 'NoMatchingEventsFound*') { Add-WdacResult $R 'WARN' 'MSI and Script log' "could not be read: $($_.Exception.Message)" } }
    }

    # ---------------------------------------------------------------- the policy the endpoints ran, and the merge base
    # The XML behind the published package (only when its SHA-256 matches the manifest); -BaseXml replaces it as the merge base
    # but must carry the same GUID
    $Pkg = Get-WdacPackageXml $Pub.Manifest
    if ($BaseXml) {
        $B = New-Object System.Xml.XmlDocument
        try { $B.Load($BaseXml) } catch { throw "STOP: -BaseXml $BaseXml is not a readable policy XML: $($_.Exception.Message). Nothing was written." }
        if ($B.SiPolicy.PolicyID -ine $Guid -or $B.SiPolicy.BasePolicyID -ine $Guid) { throw "STOP: -BaseXml $BaseXml is policy $($B.SiPolicy.PolicyID), not $Guid. Nothing was written." }
        $MergeBase = (Resolve-Path -LiteralPath $BaseXml).ProviderPath
        Add-WdacResult $R 'OK' 'Merge base' "$MergeBase (-BaseXml)"
    }
    elseif ($Pkg.Path) { $MergeBase = $Pkg.Path; Add-WdacResult $R 'OK' 'Merge base' "the published Audit v$($Pub.Version) policy: $($Pkg.Why)" }
    else { throw "STOP: $($Pkg.Why). Run this step on the reference device that built the published package, or pass -BaseXml with that policy's XML. Nothing was written." }

    # From here every run leaves a record in Harvest\<stamp>. Invoke-WdacHarvest (WDAC-Harvest.ps1) de-conflicts, asks Y/N,
    # builds, proves and writes the policy file, and returns the record it saved.
    New-Item -Path $HarvestDir -ItemType Directory -Force | Out-Null
    $Window = [ordered]@{ Since = $From; Start = $Start.ToString('o'); LastBoot = $LastBoot.ToString('o'); Activation = $(if ($Activation) { $Activation.ToString('o') } else { '' }); RebootSinceActivation = $Rebooted; LogMaxMB = $LogMB; OldestRecord = $(if ($Oldest) { $Oldest.ToString('o') } else { '' }); LogWrapped = $Wrapped }
    $Record = Invoke-WdacHarvest @{
        Results = $R; Records = $Records; MsiRecords = $MsiRecords; DeviceMap = (Get-WdacDeviceMap)
        PolicyGuid = $Guid; AuditVersion = $Pub.Version; AuditLabel = $Label; AuditGpoName = $Cfg.AuditGpoName; AuditXml = $Pkg.Path; BaseXml = $MergeBase
        Window = $Window; Level = $Level; Fallback = @($Fallback); ExcludedAppPattern = $ExcludedAppPattern; ReportOnly = [bool]$ReportOnly; NoConfirm = [bool]$NoConfirm
        SourceDir = $Cfg.SourceDir; HarvestRoot = $Cfg.HarvestRoot; HarvestDir = $HarvestDir; WorkerPath = $Worker; Stamp = $Cfg.Stamp; Prefix = $Cfg.PolicyNamePrefix
    }
    $Failed = 0
    # What the operator runs next, by outcome
    $Next = switch ($Record.Result) {
        'RulesBuilt' { 'Next: .\1_GPO_build_packages.ps1 -Mode Audit; .\2_GPO_create_gpos.ps1 -Mode Audit; .\4_GPO_validate_gpos.ps1 -Mode Audit. Endpoints in Audit move to the new version on their own. Then reboot, use every app, and run this step again.' }
        'Clean' { if ($ReportOnly) { 'Next: run this step again without -ReportOnly to write Base-Enforce.xml.' } else { 'Next: .\1_GPO_build_packages.ps1 -Mode Enforce; .\2_GPO_create_gpos.ps1 -Mode Enforce; .\4_GPO_validate_gpos.ps1; .\3_GPO_set_mode.ps1 -Mode Enforce; .\5_GPO_validate_endpoint.ps1' } }
        default { if ($ReportOnly) { 'Next: run this step again without -ReportOnly to build the rules.' } else { 'Next: decide on the files a deny rule blocks (rows above): keep them blocked with -ExcludedAppPattern, or change the base policy.' } }
    }
    Write-Host $Next -ForegroundColor Cyan
}
# A STOP (including a declined Y/N) becomes a FAIL row; once the Harvest folder exists, the reason is saved there too
catch {
    Add-WdacResult $R 'FAIL' 'Harvest' $_.Exception.Message
    if (Test-Path -LiteralPath $HarvestDir) { $Stopped.Reason = $_.Exception.Message; try { Save-WdacHarvestRecord $Stopped $HarvestDir $Cfg.HarvestRoot } catch { } }
}
# Always: result table + CSV and the end of the transcript; a finished run still exits 1 when a row FAILED
finally {
    $Failed = [math]::Max($Failed, (Write-WdacResults $R $Cfg 'Harvest'))
    Stop-WdacTranscript
}
if ($Failed) { exit 1 }
