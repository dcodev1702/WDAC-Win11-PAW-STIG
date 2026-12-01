# Step 4 - validate the WDAC GPOs from the admin side (elevated, Windows PowerShell 5.1 or PowerShell 7). Read-only.
#   .\4_GPO_validate_gpos.ps1                  # every WDAC GPO that exists (a mode not published yet is reported, not failed)
#   .\4_GPO_validate_gpos.ps1 -Mode Audit      # only the Audit GPO (FAIL if it does not exist)
#   .\4_GPO_validate_gpos.ps1 -Mode Both       # both GPOs must exist
# Checks AD + SYSVOL on EVERY domain controller: payload files and hashes, manifest, startup script, scheduled task, CSEs,
# versions, status, security filtering, links (never both enabled) and, when both are published, the same policy GUID and the
# Audit < Enforce version order (FAIL only while the Enforce link is the enabled one).
param(
    [ValidateSet('Audit', 'Enforce', 'Both')][string]$Mode,
    [string[]]$TargetOU,
    [string]$AuditGpoName,
    [string]$EnforceGpoName
)

. "$PSScriptRoot\WDAC-GPO-Common.ps1"
$Cfg = Initialize-WdacGpo -ScriptName '4_GPO_validate_gpos' -Overrides @{ TargetOU = $TargetOU; AuditGpoName = $AuditGpoName; EnforceGpoName = $EnforceGpoName }
$R = New-WdacResults
$Required = '{42B5FAAE-6536-11D2-AE5A-0000F87571E3}', '{AADCED64-746C-4633-A97C-D61349046527}', '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}', '{00000000-0000-0000-0000-000000000000}'
try {
    Import-WdacModule GroupPolicy; Import-WdacModule ActiveDirectory
    $Domain = Get-WdacDomainInfo
    $OU = Resolve-WdacTargetOU $Cfg $Domain
    $DCs = @(Get-ADDomainController -Filter * -Server $Domain.PDC | Sort-Object HostName | ForEach-Object { $_.HostName })
    $Links = @((Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks)
    $Ver = @{}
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
        $DsV = $G.Computer.DSVersion; $SvV = $G.Computer.SysvolVersion
        Add-WdacResult $R $(if ($DsV -eq $SvV -and $DsV -gt 0) { 'OK' } else { 'FAIL' }) "$M version AD/SYSVOL" "$DsV / $SvV"
        $Ad = Get-ADObject -Identity $Paths.AdPath -Properties gPCMachineExtensionNames -Server $Domain.PDC
        $Missing = @($Required | Where-Object { "$($Ad.gPCMachineExtensionNames)" -notmatch [regex]::Escape($_) })
        Add-WdacResult $R $(if ($Missing.Count -eq 0) { 'OK' } else { 'FAIL' }) "$M CSEs" $(if ($Missing) { "missing $($Missing -join ', ')" } else { 'GPP core, Registry, Scripts, GPP Scheduled Tasks registered' })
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
    if (-not @($Modes | Where-Object { $Ver[$_] }).Count) { Add-WdacResult $R 'FAIL' 'WDAC GPOs' "no WDAC GPO is published yet: run 1_GPO_build_packages.ps1 -Mode Audit and 2_GPO_create_gpos.ps1 -Mode Audit" }
}
catch { Add-WdacResult $R 'FAIL' 'Unexpected error' $_.Exception.Message }
finally {
    $Failed = Write-WdacResults $R $Cfg "GPO validation$(if ($Mode) { " ($Mode)" })"
    Stop-WdacTranscript
}
if ($Failed) { exit 1 }
