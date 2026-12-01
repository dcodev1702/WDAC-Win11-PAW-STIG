<#
.SYNOPSIS
    Step 3 of the App Control (WDAC) GPO flow: switches the target OU between the Audit and Enforce GPOs by enabling
    exactly one GPO link (or none).

.DESCRIPTION
    Run it on the reference device, after steps 2 (publish) and 4 (validate).
      -Mode Audit    Audit GPO link ENABLED, Enforce GPO link disabled.
      -Mode Enforce  Enforce GPO link ENABLED, Audit GPO link disabled.
      -Mode None     both links disabled. Devices KEEP whatever policy they already run (6_GPO_rollback.ps1 removes it).
    Only GPO links change: no GPO content, package or SYSVOL file is touched.

    Before anything changes (each failure is a STOP with nothing changed):
      - the GPO of the requested mode must publish a package (1_GPO_build_packages.ps1 and 2_GPO_create_gpos.ps1 of that
        mode, with the same settings and target OU); the other one may not be published yet;
      - when both GPOs are published they must carry the same policy GUID;
      - -Mode Enforce needs the published Enforce version above the published Audit version, or devices that run the
        Audit version would ignore it.
    -Mode Audit while the Enforce link is enabled is a WARN: devices that already run Enforce stay there (the endpoint
    script never downgrades) until a new, higher Audit package is built and published (README 11.2).

    When the OU is not already in the requested mode, the switch is shown in yellow with 'Continue? [Y/N]' (-NoConfirm
    skips the prompt; a non-interactive session without it stops). The script links any published GPO that is not
    linked yet (disabled), disables before it enables so both links are never enabled together, then reads every link
    back to prove the result. Endpoints pick the change up at the next Group Policy refresh (or with
    gpupdate /target:computer /force) and the GPP task runs about a minute later; the startup script also applies it at
    the next boot.

    Results: a transcript and a result CSV in <GpoRoot>\Logs, the summary 'Set mode <Mode>: PASSED', and exit code 1 on
    a STOP or any FAIL row.

.PARAMETER Mode
    Required. Audit, Enforce or None: the GPO link to enable on the target OU (None = both links disabled).

.PARAMETER TargetOU
    Distinguished name of the target OU, for example 'OU=PAW Workstations,DC=example,DC=mil'. Default: TargetOU in
    GPO-Settings.psd1, else the OU of this computer. It must be an OU of this domain; quote it when a name has a space.

.PARAMETER AuditGpoName
    Name of the Audit GPO. Default: AuditGpoName in GPO-Settings.psd1, else '<OU name> - AppControl Audit'.

.PARAMETER EnforceGpoName
    Name of the Enforce GPO. Default: EnforceGpoName in GPO-Settings.psd1, else '<OU name> - AppControl Enforce'.

.PARAMETER GpUpdate
    Runs 'gpupdate /target:computer /force' on THIS computer after the switch (useful on the reference device). A
    non-zero exit code is a WARN. Default: off.

.PARAMETER NoConfirm
    Skips the Y/N confirmation before the links change (automation). The change is still shown and transcribed.
    Default: ask.

.EXAMPLE
    .\3_GPO_set_mode.ps1 -Mode Audit -GpUpdate
    Enables the Audit link, disables the Enforce link, then refreshes computer policy on this device.

.EXAMPLE
    .\3_GPO_set_mode.ps1 -Mode Enforce
    Switches the OU to the Enforce GPO; stops when the Enforce package is not above the published Audit version.

.EXAMPLE
    .\3_GPO_set_mode.ps1 -Mode None
    Disables both links; devices keep the policy they already run.

.EXAMPLE
    .\3_GPO_set_mode.ps1 -Mode Audit -TargetOU 'OU=PAW Workstations,DC=example,DC=mil' -NoConfirm
    Switches a named OU to Audit without the Y/N prompt (automation).

.OUTPUTS
    <GpoRoot>\Logs\3_GPO_set_mode-<yyyyMMdd-HHmmss>.log (transcript) and .csv (Status, Check, Detail).
    Exit code 1 on a STOP or any FAIL row.

.NOTES
    File:      3_GPO_set_mode.ps1
    Step:      3 of the GPO flow (switch the OU: Audit, Enforce or None)
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-10-23
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated, RSAT GroupPolicy and ActiveDirectory modules, the right
               to link GPOs on the target OU. Dot-sources WDAC-GPO-Common.ps1 (which loads WDAC-Version.ps1 and
               WDAC-Confirm.ps1).
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/GPO/scripts)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md
#>

param(
    [Parameter(Mandatory)][ValidateSet('Audit', 'Enforce', 'None')][string]$Mode,
    [string[]]$TargetOU,
    [string]$AuditGpoName,
    [string]$EnforceGpoName,
    # Run 'gpupdate /target:computer /force' on THIS computer afterwards (handy on the proving-ground device)
    [switch]$GpUpdate,
    # Skip the Y/N confirmation before the links change (automation); default: ask
    [switch]$NoConfirm
)

# Shared helpers. Initialize-WdacGpo stops unless elevated, reads GPO-Settings.psd1 (+ parameters) and starts the transcript
. "$PSScriptRoot\WDAC-GPO-Common.ps1"
$Cfg = Initialize-WdacGpo -ScriptName '3_GPO_set_mode' -Overrides @{ TargetOU = $TargetOU; AuditGpoName = $AuditGpoName; EnforceGpoName = $EnforceGpoName }
$R = New-WdacResults
# Stays 1 (exit 1) unless the try block runs to its last line
$Failed = 1
try {
    # Links are read and written on the PDC emulator of this computer's domain
    Import-WdacModule GroupPolicy; Import-WdacModule ActiveDirectory
    $Domain = Get-WdacDomainInfo
    $OU = Resolve-WdacTargetOU $Cfg $Domain
    # The published package of each mode (a mode never published has none); the requested mode's package must exist
    $Pub = @{}
    foreach ($M in 'Audit', 'Enforce') { $P = Get-WdacPublishedPackage $Cfg $Domain $M; if ($P) { $Pub[$M] = $P } }
    if ($Mode -ne 'None' -and -not $Pub[$Mode]) {
        $Name = if ($Mode -eq 'Audit') { $Cfg.AuditGpoName } else { $Cfg.EnforceGpoName }
        throw "STOP: GPO '$Name' (from $($Cfg.GpoNameFrom["${Mode}GpoName"])) does not exist or publishes no package. Run 1_GPO_build_packages.ps1 -Mode $Mode and 2_GPO_create_gpos.ps1 -Mode $Mode first, with the same GPO-Settings.psd1 and target OU. Nothing was changed."
    }
    # Two different GUIDs would leave devices with two base policies, which intersect
    if ($Pub['Audit'] -and $Pub['Enforce'] -and $Pub['Audit'].Guid -ine $Pub['Enforce'].Guid) { throw "STOP: the Audit GPO publishes policy $($Pub['Audit'].Guid) and the Enforce GPO $($Pub['Enforce'].Guid) - they must carry the same policy. Nothing was changed." }
    # Published versions ($null for a mode not published); Enforce takes over in place only as the higher version
    $VA = if ($Pub['Audit']) { $Pub['Audit'].Version } else { $null }
    $VE = if ($Pub['Enforce']) { $Pub['Enforce'].Version } else { $null }
    if ($Mode -eq 'Enforce' -and $VA -and $VE -le $VA) { throw "STOP: the published Enforce v$VE is not above the published Audit v$VA - devices that run the Audit version would ignore it and stay in Audit. Screen with 5_1_GPO_harvest_audit_events.ps1 until CLEAN, then 1_GPO_build_packages.ps1 -Mode Enforce and 2_GPO_create_gpos.ps1 -Mode Enforce. Nothing was changed." }
    # Link state before the change (a GPO that is not linked counts as disabled)
    $Before = @{ Audit = $false; Enforce = $false }
    $Links = @((Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks)
    foreach ($M in @($Pub.Keys)) {
        $Link = $Links | Where-Object { $_.DisplayName -eq $Pub[$M].Name } | Select-Object -First 1
        if ($Link) { $Before[$M] = [bool]$Link.Enabled }
    }
    # Back to Audit needs a NEW, higher Audit package: the endpoint script never downgrades
    if ($Mode -eq 'Audit' -and $Before.Enforce) {
        Add-WdacResult $R 'WARN' 'Enforce -> Audit' "Devices that already run Enforce v$VE will NOT go back to Audit v$VA (the endpoint script never downgrades). NEXT, with the Audit link now enabled: build a new Audit package (1_GPO_build_packages.ps1 -Mode Audit) and publish it (2_GPO_create_gpos.ps1 -Mode Audit) - devices then move to the new Audit version, which is higher than v$VE."
    }
    # Ask only when the mode really changes; the same mode again re-applies the links below without a prompt.
    # N, or a non-interactive session without -NoConfirm, throws here with nothing changed.
    $Now = if ($Before.Audit -and $Before.Enforce) { 'both links enabled' } elseif ($Before.Audit) { 'Audit' } elseif ($Before.Enforce) { 'Enforce' } else { 'None' }
    if ($Now -ne $Mode) {
        Confirm-WdacChange -NoConfirm:$NoConfirm -Action "switch $OU from mode '$Now' to mode '$Mode'" -Detail @(
            "Target OU from $($Cfg.TargetOUFrom); GPOs $(Format-WdacGpoNames $Cfg)",
            $(switch ($Mode) {
                'Audit' { "Audit link ENABLED (package v$VA), Enforce link disabled. Devices log what would be blocked (Event 3076); nothing is blocked." }
                'Enforce' { "Enforce link ENABLED (package v$VE), Audit link disabled. Devices BLOCK every file the policy does not allow (Event 3077)." }
                'None' { 'Both links disabled. Devices KEEP the policy they already run (6_GPO_rollback.ps1 removes it).' }
            }),
            'Devices in the OU pick it up at the next computer policy refresh, at boot, or with gpupdate /target:computer /force.'
        )
    }
    $Want = @{ Audit = ($Mode -eq 'Audit'); Enforce = ($Mode -eq 'Enforce') }
    # Link every published GPO that is not linked yet (disabled), then disable first and enable last, so both links are never
    # enabled at the same time
    foreach ($M in @($Pub.Keys)) {
        if (-not ($Links | Where-Object { $_.DisplayName -eq $Pub[$M].Name })) { New-GPLink -Name $Pub[$M].Name -Target $OU -LinkEnabled No -Server $Domain.PDC -ErrorAction Stop | Out-Null }
    }
    # Sort-Object { $Want[$_] } puts $false first: the link to disable is set before the link to enable
    foreach ($M in @(@($Pub.Keys) | Sort-Object { $Want[$_] })) {
        Set-GPLink -Name $Pub[$M].Name -Target $OU -LinkEnabled $(if ($Want[$M]) { 'Yes' } else { 'No' }) -Server $Domain.PDC -ErrorAction Stop | Out-Null
    }
    # Read every link back from the domain: a link not in the wanted state is a FAIL
    foreach ($M in 'Audit', 'Enforce') {
        if (-not $Pub[$M]) { Add-WdacResult $R 'OK' "$M link" "'$(if ($M -eq 'Audit') { $Cfg.AuditGpoName } else { $Cfg.EnforceGpoName })' not published yet - nothing to link"; continue }
        $L = @((Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks | Where-Object { $_.DisplayName -eq $Pub[$M].Name }) | Select-Object -First 1
        $Ok = ($L -and [bool]$L.Enabled -eq $Want[$M])
        Add-WdacResult $R $(if ($Ok) { 'OK' } else { 'FAIL' }) "$M link" "$($Pub[$M].Name): enabled=$(if ($L) { $L.Enabled } else { '(not linked)' }) (was $($Before[$M])) - package v$($Pub[$M].Version)"
    }
    Add-WdacResult $R 'OK' 'Mode' "$OU is now in mode '$Mode'"
    if ($GpUpdate) {
        # 2>&1 keeps gpupdate's error text for the row; its exit code decides OK or WARN
        $Out = & gpupdate.exe /target:computer /force 2>&1
        Add-WdacResult $R $(if ($LASTEXITCODE -eq 0) { 'OK' } else { 'WARN' }) 'gpupdate (this computer)' (($Out | Where-Object { $_ -match '\S' }) -join ' ')
    }
    $Failed = 0
    Write-Host "Next: on an endpoint wait for the next refresh (or gpupdate /target:computer /force), give the task ~2 minutes, then .\5_GPO_validate_endpoint.ps1 -ExpectedMode $Mode$(if ($Mode -eq 'Audit') { '. Then, on the reference device: reboot, use every application, and run .\5_1_GPO_harvest_audit_events.ps1' })" -ForegroundColor Cyan
}
catch { Add-WdacResult $R 'FAIL' 'Set mode' $_.Exception.Message }
finally {
    # Exit 1 when the script stopped ($Failed still 1) or any row is FAIL; the table, CSV and transcript are always written
    $Failed = [math]::Max($Failed, (Write-WdacResults $R $Cfg "Set mode $Mode"))
    Stop-WdacTranscript
}
if ($Failed) { exit 1 }
