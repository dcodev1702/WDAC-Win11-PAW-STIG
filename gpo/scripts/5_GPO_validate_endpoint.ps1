<#
.SYNOPSIS
    Step 5: validates App Control on one or more endpoints after a mode change - the endpoints must run the package
    published in the WDAC GPO of the expected mode. Read-only.

.DESCRIPTION
    Run it after 3_GPO_set_mode.ps1, in every Audit round and after the switch to Enforce. It changes nothing on the
    endpoints or in the domain; it only writes its own transcript and CSV.

    The expected mode is -ExpectedMode, else the mode of the ONE enabled WDAC GPO link on the target OU (it stops
    when none or both are enabled). The expected package (base policy GUID and version) comes from that GPO's
    manifest.json in SYSVOL on the PDC emulator.

    This computer is always checked locally, without WinRM: no -ComputerName, or its NetBIOS / DNS / FQDN name,
    localhost, '.' or the loopback address. Every other name is checked over WinRM (Invoke-Command).

    Checks per computer:
      - computer account in the target OU; gpresult: the GPO of the expected mode applied, the other one not
      - scheduled task WDAC-GPO-Deploy-<Mode> present with last result 0 (a leftover other-mode task is a WARN)
      - Deploy-WDACPolicy.ps1 evidence: state.json (Deployed or NoChange), the CodeIntegrity log size it recorded
        against CILogSizeMB, the last WDAC-GPO events and deploy log lines
      - CiTool: the policy GUID active at exactly the GPO's package version, the .cip in CiPolicies\Active, Event 3099
      - Win32_DeviceGuard (0 = OFF, 1 = AUDIT, 2 = ENFORCING): Audit expects user mode 1; Enforce expects kernel 2
        and user 2 (STIG V-243450 / V-243451 PASS)
      - 3076 / 3077 counts since the last policy change in state.json (else the last 24 hours); in Enforce, a 3077
        block that does not match -BlockTestPattern is a block to review
      - other active custom base policies (WARN) and the supplemental policies of this base
      - the folders of the published package's FilePath rules, checked on the endpoint: a missing or user-writable
        folder is a WARN, worded for option 18 when the policy carries it

    After the table, the STIG check per computer in colour: green = 2 (ENFORCING, compliant), yellow = 1 (AUDIT),
    red = 0 (OFF).

.PARAMETER ComputerName
    Computers to check. Default: this computer, checked locally. Other names are checked over WinRM.

.PARAMETER ExpectedMode
    Audit or Enforce. Default: the mode of the one enabled WDAC GPO link on the target OU.

.PARAMETER BlockTestPattern
    Regex for the application you intend to keep BLOCKED (the block test in Enforce): its 3077 events count as
    expected blocks, not as blocks to review. Default: '' (none).

.PARAMETER TargetOU
    Distinguished name of the target OU. Default: TargetOU in GPO-Settings.psd1, else the OU of this computer.
    Quote it when an OU name contains a space.

.PARAMETER AuditGpoName
    Name of the Audit GPO. Default: AuditGpoName in GPO-Settings.psd1, else '<OU name> - AppControl Audit'.

.PARAMETER EnforceGpoName
    Name of the Enforce GPO. Default: EnforceGpoName in GPO-Settings.psd1, else '<OU name> - AppControl Enforce'.

.EXAMPLE
    .\5_GPO_validate_endpoint.ps1
    Checks this computer locally; the expected mode is the OU's enabled WDAC GPO link.

.EXAMPLE
    .\5_GPO_validate_endpoint.ps1 -ComputerName PAW01, PAW02
    Checks two other endpoints over WinRM.

.EXAMPLE
    .\5_GPO_validate_endpoint.ps1 -ComputerName PAW01, PAW02 -BlockTestPattern 'MyBlockedApp'
    After the switch to Enforce: blocks of MyBlockedApp are expected; any other block is listed for review.

.EXAMPLE
    .\5_GPO_validate_endpoint.ps1 -ExpectedMode Enforce
    Checks against the Enforce GPO without reading which link is enabled.

.OUTPUTS
    Result table and STIG lines on the console; transcript and PASS / WARN / FAIL CSV in <GpoRoot>\Logs
    (5_GPO_validate_endpoint-<stamp>.log / .csv). Exit 1 when any check FAILED.

.NOTES
    File:      5_GPO_validate_endpoint.ps1
    Step:      5 of the GPO flow (validate the endpoints after a mode change)
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-10-23
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated, RSAT GroupPolicy and ActiveDirectory modules;
               on each endpoint CiTool.exe (Windows 11 22H2+); WinRM for every computer other than this one
    Repo:      https://github.com/dcodev1702/WDAC-Win11-PAW-STIG (gpo/scripts)

.LINK
    https://github.com/dcodev1702/WDAC-Win11-PAW-STIG/blob/main/gpo/README.md
#>
param(
    [string[]]$ComputerName = @($env:COMPUTERNAME),
    [ValidateSet('Audit', 'Enforce')][string]$ExpectedMode,
    # Optional regex for the application you intend to keep BLOCKED; its 3077 events count as expected, not as a warning
    [string]$BlockTestPattern = '',
    [string[]]$TargetOU,
    [string]$AuditGpoName,
    [string]$EnforceGpoName
)

# Shared helpers; Initialize-WdacGpo checks elevation, reads GPO-Settings.psd1 (+ parameter overrides), starts the transcript
. "$PSScriptRoot\WDAC-GPO-Common.ps1"
$Cfg = Initialize-WdacGpo -ScriptName '5_GPO_validate_endpoint' -Overrides @{ TargetOU = $TargetOU; AuditGpoName = $AuditGpoName; EnforceGpoName = $EnforceGpoName }
$R = New-WdacResults
# Win32_DeviceGuard per computer, shown in colour after the table (green = compliant, yellow = AUDIT, red = OFF)
$Stig = New-Object System.Collections.Generic.List[object]
try {
    Import-WdacModule GroupPolicy; Import-WdacModule ActiveDirectory
    $Domain = Get-WdacDomainInfo
    $OU = Resolve-WdacTargetOU $Cfg $Domain
    # Expected mode: -ExpectedMode, else the ONE enabled WDAC link on the OU (none or both enabled = STOP)
    if (-not $ExpectedMode) {
        $On = @((Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks | Where-Object { $_.Enabled -and $_.DisplayName -in $Cfg.AuditGpoName, $Cfg.EnforceGpoName })
        if ($On.Count -ne 1) { throw "STOP: expected exactly one enabled WDAC GPO link on $OU, found $($On.Count). Pass -ExpectedMode or fix the links with 3_GPO_set_mode.ps1." }
        $ExpectedMode = if ($On[0].DisplayName -eq $Cfg.AuditGpoName) { 'Audit' } else { 'Enforce' }
    }
    $GpoName = if ($ExpectedMode -eq 'Audit') { $Cfg.AuditGpoName } else { $Cfg.EnforceGpoName }
    $OtherName = if ($ExpectedMode -eq 'Audit') { $Cfg.EnforceGpoName } else { $Cfg.AuditGpoName }
    # What the endpoints should run: the base policy GUID and version in that GPO's manifest.json (SYSVOL on the PDC emulator)
    $G = Get-GPO -Name $GpoName -Server $Domain.PDC -ErrorAction Stop
    $Paths = Get-WdacGpoPaths $G.Id $Domain
    $Man = Read-WdacManifest (Join-Path $Paths.SysvolPdc $Paths.PayloadRel)
    $Base = $Man.Policies | Where-Object { $_.Type -eq 'Base' } | Select-Object -First 1
    Add-WdacResult $R 'OK' 'Expected' "mode $ExpectedMode via '$GpoName' - base $($Base.PolicyGuid) v$($Base.Version)"

    # The probe runs ON the endpoint (in-process for this computer, else over WinRM) and returns one object with the raw facts;
    # the checks are made here. It must be self-contained: the helper functions do not exist in a remote session.
    $Probe = {
        param($Guid, $Version, $Mode, $GpoName, $OtherName)
        $Out = [ordered]@{}
        $CiTool = Join-Path $env:SystemRoot 'System32\CiTool.exe'
        $Out.OS = (Get-CimInstance Win32_OperatingSystem | ForEach-Object { "$($_.Caption) $($_.Version) ProductType $($_.ProductType)" })
        # Computer DN through ADSI, so the endpoint needs no RSAT module
        $S = [adsisearcher]"(&(objectCategory=computer)(sAMAccountName=$env:COMPUTERNAME`$))"; $Out.DN = [string]$S.FindOne().Properties.distinguishedname
        # Applied GPOs: the lines under gpresult's (English) 'Applied Group Policy Objects' heading and its underline, up to the
        # first blank line
        $Gp = @(& gpresult.exe /scope computer /r 2>&1)
        $Start = [array]::IndexOf($Gp, ($Gp | Where-Object { $_ -match 'Applied Group Policy Objects' } | Select-Object -First 1))
        $Applied = @(); if ($Start -ge 0) { for ($i = $Start + 2; $i -lt $Gp.Count -and $Gp[$i].Trim(); $i++) { $Applied += $Gp[$i].Trim() } }
        $Out.AppliedGpos = $Applied
        # Both deploy tasks (the expected one, and a leftover of the other mode) and the evidence Deploy-WDACPolicy.ps1 leaves
        $Out.Task = foreach ($M in 'Audit', 'Enforce') { $T = Get-ScheduledTask -TaskName "WDAC-GPO-Deploy-$M" -ErrorAction SilentlyContinue; if ($T) { $I = $T | Get-ScheduledTaskInfo; [pscustomobject]@{ Name = $T.TaskName; State = "$($T.State)"; LastRun = "$($I.LastRunTime)"; LastResult = $I.LastTaskResult; NextRun = "$($I.NextRunTime)" } } }
        $StateFile = Join-Path $env:ProgramData 'WDAC-GPO\state.json'
        $Out.State = if (Test-Path $StateFile) { Get-Content $StateFile -Raw | ConvertFrom-Json } else { $null }
        $LogFile = Join-Path $env:SystemRoot 'Logs\WDAC-GPO\Deploy-WDACPolicy.log'
        $Out.LogTail = if (Test-Path $LogFile) { @(Get-Content $LogFile -Tail 8) } else { @() }
        # Every event query goes through $Query: "no events" is an empty result, any other failure becomes a note (a WARN row)
        # instead of stopping the whole validation. Get-WinEvent THROWS "The parameter is incorrect." for an event source that is
        # not registered, whatever -ErrorAction says - and WDAC-GPO exists only after Deploy-WDACPolicy.ps1 has run here.
        $Notes = New-Object System.Collections.Generic.List[string]
        $Query = {
            param([hashtable]$Filter, [int]$Max, [string]$What)
            try { if ($Max) { Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop } else { Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop } }
            catch { if ("$($_.FullyQualifiedErrorId)" -notlike 'NoMatchingEventsFound*') { $Notes.Add("${What}: $($_.Exception.Message)") } }
        }
        $HasSource = try { [Diagnostics.EventLog]::SourceExists('WDAC-GPO') } catch { $false }
        if (-not $HasSource) { $Notes.Add('Application log: event source WDAC-GPO is not registered - Deploy-WDACPolicy.ps1 (GPO startup script / scheduled task) has not run on this computer yet') }
        $Out.Events = if ($HasSource) { @(& $Query @{ LogName = 'Application'; ProviderName = 'WDAC-GPO' } 6 'Application log, source WDAC-GPO' | ForEach-Object { "$($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) $($_.Id) $($_.LevelDisplayName): $($_.Message)" }) } else { @() }
        # CiTool: this GUID, other active custom base policies (they would intersect) and the supplementals of this base
        $Pol = @((& $CiTool --list-policies -json | ConvertFrom-Json).Policies)
        $G2 = $Guid.Trim('{}').ToLower()
        $Out.Policy = $Pol | Where-Object { $_.PolicyID -eq $G2 } | Select-Object -First 1 PolicyID, FriendlyName, VersionString, IsEnforced, IsAuthorized, PolicyOptions
        $Out.OtherBases = @($Pol | Where-Object { -not $_.IsSystemPolicy -and $_.IsEnforced -and $_.PolicyID -eq $_.BasePolicyID -and $_.PolicyID -ne $G2 } | ForEach-Object { "$($_.FriendlyName) {$($_.PolicyID)}" })
        $Out.Supplementals = @($Pol | Where-Object { -not $_.IsSystemPolicy -and $_.BasePolicyID -eq $G2 -and $_.PolicyID -ne $G2 } | ForEach-Object { "$($_.FriendlyName) v$($_.VersionString) authorized=$($_.IsAuthorized)" })
        $Out.CipOnDisk = Test-Path (Join-Path $env:SystemRoot "System32\CodeIntegrity\CiPolicies\Active\{$G2}.cip")
        $DG = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
        $Out.KMCI = [int]$DG.CodeIntegrityPolicyEnforcementStatus; $Out.UMCI = [int]$DG.UsermodeCodeIntegrityPolicyEnforcementStatus
        # Event window: since the last policy change recorded in state.json, else the last 24 hours. Event 3099 is read from
        # 2 minutes earlier so the activation that the change itself logged is included.
        $Since = if ($Out.State -and $Out.State.LastChange) { [datetime]$Out.State.LastChange } else { (Get-Date).AddHours(-24) }
        $Out.Since = $Since.ToString('yyyy-MM-dd HH:mm:ss')
        $Out.Ev3099 = @(& $Query @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3099; StartTime = $Since.AddMinutes(-2) } 0 'CodeIntegrity 3099' | Where-Object { $_.Message -match $G2 } | Select-Object -First 1 | ForEach-Object { "$($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) $($_.Message)" })
        $Out.Count3076 = @(& $Query @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3076; StartTime = $Since } 0 'CodeIntegrity 3076').Count
        $Blocks = @(& $Query @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3077; StartTime = $Since } 0 'CodeIntegrity 3077')
        $Out.Count3077 = $Blocks.Count
        # Each blocked file once, as '<file> <- <process>'; the \Device\HarddiskVolumeN prefix is shown as the system drive
        $Out.BlockedFiles = @($Blocks | ForEach-Object { $D = ([xml]$_.ToXml()).Event.EventData.Data; "$((($D | Where-Object { $_.Name -eq 'File Name' }).'#text') -replace '^\\Device\\HarddiskVolume\d+', $env:SystemDrive) <- $(Split-Path -Leaf (($D | Where-Object { $_.Name -eq 'Process Name' }).'#text'))" } | Select-Object -Unique)
        $Out.Notes = $Notes.ToArray()
        return [pscustomobject]$Out
    }

    foreach ($Computer in $ComputerName) {
        # This computer (by NetBIOS, DNS or FQDN name, localhost or '.') is checked in-process; only other computers use WinRM
        $Local = Test-WdacLocalComputer $Computer
        $C = $Computer
        # A computer that can't be probed (WinRM down, name not found, access denied) is ONE FAIL row for that computer;
        # the loop goes on, so the computers after it are still checked
        try {
            $X = if ($Local) { & $Probe $Base.PolicyGuid $Base.Version $ExpectedMode $GpoName $OtherName }
                 else { Invoke-Command -ComputerName $Computer -ScriptBlock $Probe -ArgumentList $Base.PolicyGuid, $Base.Version, $ExpectedMode, $GpoName, $OtherName -ErrorAction Stop }
        }
        catch {
            Add-WdacResult $R 'FAIL' "$C not checked" "$($_.Exception.Message) - check the name and WinRM (Test-WSMan $C), or run this step on that computer without -ComputerName"
            continue
        }
        # From here the probe's facts become PASS / WARN / FAIL rows: OU, applied GPOs, task, last deployment run
        Add-WdacResult $R 'OK' "$C OS" $X.OS
        Add-WdacResult $R $(if ($X.DN -match [regex]::Escape(",$OU") -or $X.DN.EndsWith($OU)) { 'OK' } else { 'FAIL' }) "$C in target OU" $X.DN
        $HasMine = $X.AppliedGpos -contains $GpoName; $HasOther = $X.AppliedGpos -contains $OtherName
        Add-WdacResult $R $(if ($HasMine -and -not $HasOther) { 'OK' } else { 'FAIL' }) "$C applied GPOs" ($X.AppliedGpos -join '; ')
        $Mine = @($X.Task | Where-Object { $_.Name -eq "WDAC-GPO-Deploy-$ExpectedMode" }); $Other = @($X.Task | Where-Object { $_.Name -ne "WDAC-GPO-Deploy-$ExpectedMode" })
        Add-WdacResult $R $(if ($Mine -and $Mine[0].LastResult -eq 0) { 'OK' } elseif ($Mine) { 'WARN' } else { 'FAIL' }) "$C scheduled task" $(if ($Mine) { "$($Mine[0].Name) $($Mine[0].State), last run $($Mine[0].LastRun) result $($Mine[0].LastResult), next $($Mine[0].NextRun)" } else { "WDAC-GPO-Deploy-$ExpectedMode not present (run gpupdate /target:computer /force)" })
        if ($Other) { Add-WdacResult $R 'WARN' "$C other-mode task" "$($Other.Name -join ', ') still present (removed at the next policy refresh)" }
        Add-WdacResult $R $(if ($X.State -and $X.State.Result -in 'Deployed', 'NoChange') { 'OK' } else { 'WARN' }) "$C last deployment run" $(if ($X.State) { "$($X.State.LastRun) mode $($X.State.Mode): $($X.State.Result); " + ((@($X.State.Policies) | ForEach-Object { "$($_.Name) $($_.Action) $($_.Before) -> $($_.After)" }) -join '; ') } else { 'no state.json yet' })
        # The endpoint script records the CodeIntegrity log size it set (raised to the manifest's CILogSizeMB, never lowered)
        if ($X.State -and $X.State.PSObject.Properties.Name -contains 'CILog') {
            $L = $X.State.CILog; $LOk = ([double]$L.AfterMB -ge [double]$L.WantMB)
            Add-WdacResult $R $(if ($LOk) { 'OK' } else { 'WARN' }) "$C CodeIntegrity log" "$($L.AfterMB) MB at the last run (CILogSizeMB $($L.WantMB); $($L.Action))$(if (-not $LOk) { ' - 5_1 may miss 3076 events of a busy boot; see event 2006 in the Application log' })"
        }
        elseif ($X.State) { Add-WdacResult $R 'WARN' "$C CodeIntegrity log" 'state.json has no CILog record - the endpoint ran a Deploy-WDACPolicy.ps1 from before the log-size step; publish a new package (1 and 2)' }
        # The active version must EQUAL the GPO's package version: a newer one fails too, because the endpoint never downgrades
        $P = $X.Policy
        $VerOk =($P -and $P.IsEnforced -and $P.VersionString -eq $Base.Version)
        Add-WdacResult $R $(if ($VerOk) { 'OK' } else { 'FAIL' }) "$C active policy" $(if ($P) { "$($P.FriendlyName) {$($P.PolicyID)} v$($P.VersionString) active=$($P.IsEnforced) authorized=$($P.IsAuthorized) (GPO package v$($Base.Version))" } else { 'policy not present' })
        if ($VerOk -and $Man.PSObject.Properties.Name -contains 'Options') {
            $Want18 = Test-WdacFilePathProtectionOff @($Man.Options)
            $Has18 = Test-WdacFilePathProtectionOff @($P.PolicyOptions)
            Add-WdacResult $R $(if ($Has18 -eq $Want18) { 'OK' } else { 'FAIL' }) "$C option 18" "active: $(if ($Has18) { 'ON' } else { 'OFF' }); published: $(if ($Want18) { 'ON' } else { 'OFF' })"
        }
        Add-WdacResult $R $(if ($X.CipOnDisk) { 'OK' } else { 'FAIL' }) "$C .cip on disk" "CiPolicies\Active\$($Base.PolicyGuid).cip present=$($X.CipOnDisk)"
        Add-WdacResult $R $(if ($X.Ev3099) { 'OK' } else { 'WARN' }) "$C Event 3099" $(if ($X.Ev3099) { $X.Ev3099 -join '' } else { "none since $($X.Since)" })
        $Stig.Add([pscustomobject]@{ Computer = $C; Kmci = $X.KMCI; Umci = $X.UMCI })
        # STIG verdict: Enforce needs kernel 2 and user 2; Audit expects user 1 (V-243451 stays open until Enforce)
        $StigOk = if ($ExpectedMode -eq 'Enforce') { $X.KMCI -eq 2 -and $X.UMCI -eq 2 } else { $X.UMCI -eq 1 }
        Add-WdacResult $R $(if ($StigOk) { 'OK' } else { 'FAIL' }) "$C Win32_DeviceGuard" "$(Format-WdacStig $X.KMCI $X.UMCI) - $(if ($ExpectedMode -eq 'Enforce') { if ($StigOk) { 'both PASS' } else { 'expected 2 (ENFORCING) for both' } } else { 'user mode 1 (AUDIT) expected in Audit mode: V-243451 stays open until Enforce' })"
        # 3077 blocks: the ones matching -BlockTestPattern are expected; any other block means an approved app is not in the policy
        $Expected = @($X.BlockedFiles | Where-Object { $BlockTestPattern -and $_ -match $BlockTestPattern })
        $Unexpected = @($X.BlockedFiles | Where-Object { -not ($BlockTestPattern -and $_ -match $BlockTestPattern) })
        Add-WdacResult $R $(if ($ExpectedMode -eq 'Audit' -or $Unexpected.Count -eq 0) { 'OK' } else { 'WARN' }) "$C events since $($X.Since)" "3076 (would block) = $($X.Count3076), 3077 (blocked) = $($X.Count3077)$(if ($ExpectedMode -eq 'Audit' -and $X.Count3076) { ' - on the reference device: reboot, use every application, then 5_1_GPO_harvest_audit_events.ps1 turns them into rules (or reports CLEAN) before enforcing' })"
        if ($Expected) { Add-WdacResult $R 'OK' "$C expected blocks" "matching '$BlockTestPattern': $($Expected -join '; ')" }
        if ($Unexpected) { Add-WdacResult $R 'WARN' "$C blocks to review" (($Unexpected -join '; ') + ' - an approved app is missing from the policy: screen it in Audit (5_1), then build and publish a new Enforce package') }
        foreach ($Note in @($X.Notes)) { Add-WdacResult $R 'WARN' "$C event query" $Note }
        if ($X.OtherBases) { Add-WdacResult $R 'WARN' "$C other base policies" ($X.OtherBases -join '; ') }
        if ($X.Supplementals) { Add-WdacResult $R 'OK' "$C supplementals" ($X.Supplementals -join '; ') }
        foreach ($Line in @($X.LogTail | Select-Object -Last 3)) { Add-WdacResult $R 'OK' "$C deploy log" $Line }
        # FilePath rule folders on this endpoint: the folders listed in the published manifest must be admin-only. Without option 18 a
        # user-writable folder makes Windows ignore the rule (files BLOCKED); with option 18 it honors it (users could run files there).
        if ($Man.PSObject.Properties.Name -notcontains 'FilePathRules') { Add-WdacResult $R 'WARN' "$C FilePath folders" 'the published manifest has no FilePathRules (built before this check) - rebuild and publish with 1_GPO_build_packages.ps1 and 2_GPO_create_gpos.ps1 to check them' }
        else {
            $Rules = [string[]]@($Man.FilePathRules)
            # (, $Rules) passes the array as ONE argument; without the comma Invoke-Command would spread it over the parameters.
            # A WinRM failure here is a FAIL row for this computer only, like the probe above.
            try {
                $Folders = if ($Local) { & $WdacFilePathFolderCheck $Rules }
                           else { Invoke-Command -ComputerName $Computer -ScriptBlock $WdacFilePathFolderCheck -ArgumentList (, $Rules) -ErrorAction Stop }
                $Off = ($Man.PSObject.Properties.Name -contains 'Options') -and (Test-WdacFilePathProtectionOff @($Man.Options))
                Add-WdacFolderCheckResults $R $Folders $C -ProtectionOff:$Off
            }
            catch { Add-WdacResult $R 'FAIL' "$C FilePath folders" "not checked: $($_.Exception.Message)" }
        }
    }
}
# A STOP or any other error becomes one FAIL row, with the line it came from
catch { Add-WdacResult $R 'FAIL' 'Unexpected error' "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber): $("$($_.InvocationInfo.Line)".Trim()))" }
# Always: result table + CSV, the STIG lines in colour, end of the transcript; exit 1 when any row FAILED
finally {
    $Failed = Write-WdacResults $R $Cfg "Endpoint validation ($ExpectedMode)"
    foreach ($S in $Stig) { Write-WdacStigStatus $S.Computer $S.Kmci $S.Umci }
    Stop-WdacTranscript
}
if ($Failed) { exit 1 }
