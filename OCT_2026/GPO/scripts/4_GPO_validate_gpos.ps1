<#
.SYNOPSIS
    Step 4 of the App Control (WDAC) GPO flow: read-only validation of the Audit and Enforce GPOs from the admin side -
    AD, SYSVOL (the payload on every domain controller), links and the Audit < Enforce version order.

.DESCRIPTION
    Run it after every publish (step 2) and before switching modes (step 3). It changes nothing in Active Directory,
    Group Policy or SYSVOL. For each GPO it is asked about it checks:
      - GPO status UserSettingsDisabled (else WARN), AD and SYSVOL computer versions equal and above 0, and the four
        client-side extensions (GPP core, Registry, Scripts, GPP Scheduled Tasks) in gPCMachineExtensionNames;
      - security filtering (GpoApply for Authenticated Users or Domain Computers, else WARN), a WMI filter (WARN), and
        SyncForegroundPolicy = 1, 'Always wait for the network' (else WARN);
      - manifest.json of the right mode, and on EVERY domain controller the policy files and Deploy-WDACPolicy.ps1 with
        the SHA-256 hashes recorded in the manifest;
      - scripts.ini and ScheduledTasks.xml in the PDC emulator's SYSVOL: they must run this GPO's Deploy-WDACPolicy.ps1
        with -Mode <Mode> -NoConfirm, and the task must be WDAC-GPO-Deploy-<Mode>, run as SYSTEM, with removePolicy=1;
      - the link to the target OU.
    When both GPOs are published: the same policy GUID, and Enforce above Audit. That order is a WARN between screening
    rounds and a FAIL only while the Enforce link is the enabled one. It always reports the active mode of the OU (None,
    Audit or Enforce), and FAILS when both links are enabled or when no checked GPO publishes a package yet.

    Results: a transcript and a result CSV in <GpoRoot>\Logs, the summary 'GPO validation (<Mode>): PASSED' (or
    'GPO validation: PASSED' without -Mode), and exit code 1 when any row is FAIL.

.PARAMETER Mode
    Audit, Enforce or Both. Audit / Enforce: only that GPO, which must exist (FAIL if not). Both: both GPOs must exist.
    Default (omitted): both GPOs, and one that does not exist yet is reported as not published instead of failed; at
    least one of them must publish a package.

.PARAMETER TargetOU
    Distinguished name of the target OU, for example 'OU=PAW Workstations,DC=example,DC=mil'. Default: TargetOU in
    GPO-Settings.psd1, else the OU of this computer. It must be an OU of this domain; quote it when a name has a space.

.PARAMETER AuditGpoName
    Name of the Audit GPO. Default: AuditGpoName in GPO-Settings.psd1, else '<OU name> - AppControl Audit'.

.PARAMETER EnforceGpoName
    Name of the Enforce GPO. Default: EnforceGpoName in GPO-Settings.psd1, else '<OU name> - AppControl Enforce'.

.EXAMPLE
    .\4_GPO_validate_gpos.ps1
    Validates every WDAC GPO that exists; a mode not published yet is reported, not failed.

.EXAMPLE
    .\4_GPO_validate_gpos.ps1 -Mode Audit
    Validates only the Audit GPO, and FAILS if it does not exist.

.EXAMPLE
    .\4_GPO_validate_gpos.ps1 -Mode Both -TargetOU 'OU=PAW Workstations,DC=example,DC=mil'
    Requires both GPOs and validates them against a named OU.

.OUTPUTS
    <GpoRoot>\Logs\4_GPO_validate_gpos-<yyyyMMdd-HHmmss>.log (transcript) and .csv (Status, Check, Detail).
    Exit code 1 when any row is FAIL.

.NOTES
    File:      4_GPO_validate_gpos.ps1
    Step:      4 of the GPO flow (validate the GPOs, read-only)
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-10-23
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated, RSAT GroupPolicy and ActiveDirectory modules, read
               access to SYSVOL on every domain controller. Dot-sources WDAC-GPO-Common.ps1 (which loads
               WDAC-Version.ps1 and WDAC-Confirm.ps1).
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/GPO/scripts)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md
#>

param(
    [ValidateSet('Audit', 'Enforce', 'Both')][string]$Mode,
    [string[]]$TargetOU,
    [string]$AuditGpoName,
    [string]$EnforceGpoName
)

# Shared helpers. Initialize-WdacGpo stops unless elevated, reads GPO-Settings.psd1 (+ parameters) and starts the transcript
. "$PSScriptRoot\WDAC-GPO-Common.ps1"
$Cfg = Initialize-WdacGpo -ScriptName '4_GPO_validate_gpos' -Overrides @{ TargetOU = $TargetOU; AuditGpoName = $AuditGpoName; EnforceGpoName = $EnforceGpoName }
$R = New-WdacResults
# CSE GUIDs every WDAC GPO must register (step 2 writes them): Scripts, GPP Scheduled Tasks, Registry, GPP core
$Required = '{42B5FAAE-6536-11D2-AE5A-0000F87571E3}', '{AADCED64-746C-4633-A97C-D61349046527}', '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}', '{00000000-0000-0000-0000-000000000000}'
try {
    Import-WdacModule GroupPolicy; Import-WdacModule ActiveDirectory
    $Domain = Get-WdacDomainInfo
    $OU = Resolve-WdacTargetOU $Cfg $Domain
    # Every DC: the payload is compared on each one, to catch SYSVOL replication that has not finished
    $DCs = @(Get-ADDomainController -Filter * -Server $Domain.PDC | Sort-Object HostName | ForEach-Object { $_.HostName })
    $Links = @((Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks)
    # Base policy version and GUID per mode, filled in the loop and compared after it
    $Ver = @{}
    # -Mode Both and no -Mode check both GPOs; any -Mode makes a missing GPO a FAIL
    $Modes = switch ($Mode) { 'Audit' { @('Audit') } 'Enforce' { @('Enforce') } default { @('Audit', 'Enforce') } }
    foreach ($M in $Modes) {
        $Name = if ($M -eq 'Audit') { $Cfg.AuditGpoName } else { $Cfg.EnforceGpoName }
        $G = Get-GPO -Name $Name -Server $Domain.PDC -ErrorAction SilentlyContinue
        if (-not $G) {
            if ($Mode) { Add-WdacResult $R 'FAIL' "$M GPO" "'$Name' not found - 2_GPO_create_gpos.ps1 -Mode $M" }
            else { Add-WdacResult $R 'OK' "$M GPO" "'$Name' not published yet (2_GPO_create_gpos.ps1 -Mode $M) - not checked" }
            continue
        }
        $Paths = Get-WdacGpoPaths $G.Id $Domain
        Add-WdacResult $R 'OK' "$M GPO" "'$Name' {$($G.Id)} - modified $($G.ModificationTime)"
        Add-WdacResult $R $(if ("$($G.GpoStatus)" -eq 'UserSettingsDisabled') { 'OK' } else { 'WARN' }) "$M status" "$($G.GpoStatus)"
        # AD (DSVersion) and SYSVOL (GPT.INI) versions differ while replication or a manual edit is in progress
        $DsV = $G.Computer.DSVersion; $SvV = $G.Computer.SysvolVersion
        Add-WdacResult $R $(if ($DsV -eq $SvV -and $DsV -gt 0) { 'OK' } else { 'FAIL' }) "$M version AD/SYSVOL" "$DsV / $SvV"
        $Ad = Get-ADObject -Identity $Paths.AdPath -Properties gPCMachineExtensionNames -Server $Domain.PDC
        $Missing = @($Required | Where-Object { "$($Ad.gPCMachineExtensionNames)" -notmatch [regex]::Escape($_) })
        Add-WdacResult $R $(if ($Missing.Count -eq 0) { 'OK' } else { 'FAIL' }) "$M CSEs" $(if ($Missing) { "missing $($Missing -join ', ')" } else { 'GPP core, Registry, Scripts, GPP Scheduled Tasks registered' })
        # Security filtering: the GPO must apply to the computers (GpoApply for Authenticated Users or Domain Computers)
        $Apply = @(Get-GPPermission -Name $Name -All -Server $Domain.PDC | Where-Object { "$($_.Permission)" -eq 'GpoApply' } | ForEach-Object { $_.Trustee.Name })
        Add-WdacResult $R $(if ($Apply -match 'Authenticated Users|Domain Computers') { 'OK' } else { 'WARN' }) "$M security filtering" "GpoApply: $($Apply -join ', ')"
        if ($G.WmiFilter) { Add-WdacResult $R 'WARN' "$M WMI filter" "$($G.WmiFilter.Name)" }
        try { $Sync = Get-GPRegistryValue -Name $Name -Server $Domain.PDC -Key 'HKLM\Software\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon' -ValueName 'SyncForegroundPolicy' -ErrorAction Stop; Add-WdacResult $R $(if ($Sync.Value -eq 1) { 'OK' } else { 'WARN' }) "$M wait for network" "SyncForegroundPolicy = $($Sync.Value)" }
        catch { Add-WdacResult $R 'WARN' "$M wait for network" 'SyncForegroundPolicy not set' }

        # ------------------------------------------------------------ manifest + payload on every DC
        $Man = Read-WdacManifest (Join-Path $Paths.SysvolPdc $Paths.PayloadRel)
        if (-not $Man) { Add-WdacResult $R 'FAIL' "$M manifest" 'manifest.json missing in SYSVOL'; continue }
        Add-WdacResult $R $(if ($Man.Mode -eq $M) { 'OK' } else { 'FAIL' }) "$M manifest" "Mode $($Man.Mode), built $($Man.BuiltAt) on $($Man.BuiltOn) from $($Man.SourceXml)"
        $Base = $Man.Policies | Where-Object { $_.Type -eq 'Base' } | Select-Object -First 1
        $Ver[$M] = [version]$Base.Version; $Ver["$M-Guid"] = $Base.PolicyGuid
        # The payload as each DC serves it: every file present, hashes equal to the manifest
        foreach ($DC in $DCs) {
            $Dir = "\\$DC\SYSVOL\$($Domain.DnsRoot)\Policies\$($Paths.Id)\$($Paths.PayloadRel)"
            $Bad = New-Object System.Collections.Generic.List[string]
            foreach ($P in @($Man.Policies)) { $F = Join-Path $Dir $P.File; if (-not (Test-Path -LiteralPath $F)) { $Bad.Add("$($P.File) missing") } elseif ((Get-FileHash -LiteralPath $F -Algorithm SHA256).Hash -ne $P.Sha256) { $Bad.Add("$($P.File) hash differs") } }
            $Ds = Join-Path $Dir 'Deploy-WDACPolicy.ps1'
            if (-not (Test-Path -LiteralPath $Ds)) { $Bad.Add('Deploy-WDACPolicy.ps1 missing') } elseif ($Man.DeployScriptSha256 -and (Get-FileHash -LiteralPath $Ds -Algorithm SHA256).Hash -ne $Man.DeployScriptSha256) { $Bad.Add('Deploy-WDACPolicy.ps1 hash differs') }
            Add-WdacResult $R $(if ($Bad.Count) { 'FAIL' } else { 'OK' }) "$M payload on $DC" $(if ($Bad.Count) { $Bad -join '; ' } else { "$(@($Man.Policies).Count) policy file(s) + deploy script, hashes match: " + ((@($Man.Policies) | ForEach-Object { "$($_.Type) v$($_.Version)" }) -join ', ') })
        }

        # ------------------------------------------------------------ startup script + scheduled task definitions
        $Ini = Join-Path $Paths.SysvolPdc 'Machine\Scripts\scripts.ini'
        $IniText = if (Test-Path -LiteralPath $Ini) { [IO.File]::ReadAllText($Ini) } else { '' }
        # The detail shows the raw scripts.ini line, so it starts with the entry index ("0Parameters=...")
        $IniOk = ($IniText -match '\[Startup\]' -and $IniText -match 'powershell\.exe' -and $IniText -match [regex]::Escape("$($Paths.Id)\$($Paths.PayloadRel)\Deploy-WDACPolicy.ps1") -and $IniText -match "-Mode $M" -and $IniText -match '-NoConfirm')
        Add-WdacResult $R $(if ($IniOk) { 'OK' } else { 'FAIL' }) "$M startup script" $(if ($IniOk) { (($IniText -split "`r?`n") | Where-Object { $_ -match 'Parameters=' }) -join '' } else { "scripts.ini missing or wrong ($Ini) - it must run Deploy-WDACPolicy.ps1 -Mode $M -NoConfirm; re-run 2_GPO_create_gpos.ps1" })
        # GPP task: its name, SYSTEM, removed when the GPO stops applying, and this GPO's script with -Mode and -NoConfirm
        $TaskFile = Join-Path $Paths.SysvolPdc 'Machine\Preferences\ScheduledTasks\ScheduledTasks.xml'
        if (Test-Path -LiteralPath $TaskFile) {
            $T = New-Object System.Xml.XmlDocument; $T.Load($TaskFile)
            $Tv = $T.ScheduledTasks.TaskV2
            $TaskArgs = $Tv.Properties.Task.Actions.Exec.Arguments
            $Int = $Tv.Properties.Task.Triggers.TimeTrigger.Repetition.Interval
            $TOk = ($Tv.name -eq "WDAC-GPO-Deploy-$M" -and $Tv.removePolicy -eq '1' -and $Tv.Properties.runAs -eq 'NT AUTHORITY\System' -and $TaskArgs -match "-Mode $M" -and $TaskArgs -match '-NoConfirm' -and $TaskArgs -match [regex]::Escape($Paths.Id))
            Add-WdacResult $R $(if ($TOk) { 'OK' } else { 'FAIL' }) "$M scheduled task" "$($Tv.name) runAs $($Tv.Properties.runAs), every $Int + at creation, removePolicy=$($Tv.removePolicy)$(if ($TaskArgs -notmatch '-NoConfirm') { ' - arguments lack -NoConfirm; re-run 2_GPO_create_gpos.ps1' })"
        }
        else { Add-WdacResult $R 'FAIL' "$M scheduled task" "ScheduledTasks.xml missing ($TaskFile)" }

        # ------------------------------------------------------------ link
        $L = $Links | Where-Object { $_.DisplayName -eq $Name }
        Add-WdacResult $R $(if ($L) { 'OK' } else { 'FAIL' }) "$M link" $(if ($L) { "linked to $OU, enabled=$($L.Enabled), enforced=$($L.Enforced), order $($L.Order)" } else { "not linked to $OU" })
    }
    # Active mode from the enabled links of the two WDAC GPOs (BOTH is a FAIL below)
    $On = @($Links | Where-Object { $_.DisplayName -in $Cfg.AuditGpoName, $Cfg.EnforceGpoName -and $_.Enabled })
    $ModeNow = if ($On.Count -eq 0) { 'None' } elseif ($On.Count -gt 1) { 'BOTH' } elseif ($On[0].DisplayName -eq $Cfg.AuditGpoName) { 'Audit' } else { 'Enforce' }
    if ($Ver.Audit -and $Ver.Enforce) {
        Add-WdacResult $R $(if ($Ver['Audit-Guid'] -ieq $Ver['Enforce-Guid']) { 'OK' } else { 'FAIL' }) 'Same policy GUID' "$($Ver['Audit-Guid']) / $($Ver['Enforce-Guid'])"
        # Audit and Enforce are built separately: between harvest rounds the Audit package is newer than the last Enforce package.
        # That only breaks the OU while the Enforce link is enabled (devices on the newer Audit version would never take Enforce).
        $Order = if ($Ver.Enforce -gt $Ver.Audit) { 'OK' } elseif ($ModeNow -eq 'Enforce') { 'FAIL' } else { 'WARN' }
        Add-WdacResult $R $Order 'Version order' $(if ($Order -eq 'OK') { "Audit v$($Ver.Audit) < Enforce v$($Ver.Enforce)" } else { "Enforce v$($Ver.Enforce) is not above Audit v$($Ver.Audit) - before 3_GPO_set_mode.ps1 -Mode Enforce, screen with 5_1 until CLEAN and publish a new Enforce package (1 -Mode Enforce, 2 -Mode Enforce)" })
    }
    Add-WdacResult $R $(if ($ModeNow -eq 'BOTH') { 'FAIL' } else { 'OK' }) 'Active mode for the OU' $(if ($ModeNow -eq 'BOTH') { 'BOTH links are enabled - run 3_GPO_set_mode.ps1' } else { $ModeNow })
    # No checked GPO publishes a package: nothing was validated, so FAIL
    if (-not @($Modes | Where-Object { $Ver[$_] }).Count) { Add-WdacResult $R 'FAIL' 'WDAC GPOs' "no WDAC GPO is published yet: run 1_GPO_build_packages.ps1 -Mode Audit and 2_GPO_create_gpos.ps1 -Mode Audit" }
}
catch { Add-WdacResult $R 'FAIL' 'Unexpected error' $_.Exception.Message }
finally {
    # Print the table, write the CSV and close the transcript; $Failed = the number of FAIL rows
    $Failed = Write-WdacResults $R $Cfg "GPO validation$(if ($Mode) { " ($Mode)" })"
    Stop-WdacTranscript
}
# Exit code 1 for automation when any check failed
if ($Failed) { exit 1 }
