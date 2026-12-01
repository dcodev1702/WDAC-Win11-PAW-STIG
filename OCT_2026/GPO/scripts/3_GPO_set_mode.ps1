# Step 3 - switch the target OU between the two GPOs (elevated, Windows PowerShell 5.1 or PowerShell 7).
#   -Mode Audit    Audit GPO link ENABLED,  Enforce GPO link disabled
#   -Mode Enforce  Enforce GPO link ENABLED, Audit GPO link disabled
#   -Mode None     both links disabled (devices KEEP whatever policy they already have - see 6_GPO_rollback.ps1)
# Only the GPO of the requested mode must exist (2_GPO_create_gpos.ps1 -Mode <Mode>); the other one may not be published yet.
# -Mode Enforce stops, with nothing changed, when the Enforce package is not above the published Audit version (devices that run
# the Audit version would ignore it).
# Endpoints pick the change up at the next Group Policy refresh (or: gpupdate /target:computer /force) and the GPP task runs
# about a minute later; the startup script also applies it at the next boot.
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

. "$PSScriptRoot\WDAC-GPO-Common.ps1"
$Cfg = Initialize-WdacGpo -ScriptName '3_GPO_set_mode' -Overrides @{ TargetOU = $TargetOU; AuditGpoName = $AuditGpoName; EnforceGpoName = $EnforceGpoName }
$R = New-WdacResults
$Failed = 1
try {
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
    if ($Pub['Audit'] -and $Pub['Enforce'] -and $Pub['Audit'].Guid -ine $Pub['Enforce'].Guid) { throw "STOP: the Audit GPO publishes policy $($Pub['Audit'].Guid) and the Enforce GPO $($Pub['Enforce'].Guid) - they must carry the same policy. Nothing was changed." }
    $VA = if ($Pub['Audit']) { $Pub['Audit'].Version } else { $null }
    $VE = if ($Pub['Enforce']) { $Pub['Enforce'].Version } else { $null }
    if ($Mode -eq 'Enforce' -and $VA -and $VE -le $VA) { throw "STOP: the published Enforce v$VE is not above the published Audit v$VA - devices that run the Audit version would ignore it and stay in Audit. Screen with 5_1_GPO_harvest_audit_events.ps1 until CLEAN, then 1_GPO_build_packages.ps1 -Mode Enforce and 2_GPO_create_gpos.ps1 -Mode Enforce. Nothing was changed." }
    $Before = @{ Audit = $false; Enforce = $false }
    $Links = @((Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks)
    foreach ($M in @($Pub.Keys)) {
        $Link = $Links | Where-Object { $_.DisplayName -eq $Pub[$M].Name } | Select-Object -First 1
        if ($Link) { $Before[$M] = [bool]$Link.Enabled }
    }
    if ($Mode -eq 'Audit' -and $Before.Enforce) {
        Add-WdacResult $R 'WARN' 'Enforce -> Audit' "Devices that already run Enforce v$VE will NOT go back to Audit v$VA (the endpoint script never downgrades). NEXT, with the Audit link now enabled: build a new Audit package (1_GPO_build_packages.ps1 -Mode Audit) and publish it (2_GPO_create_gpos.ps1 -Mode Audit) - devices then move to the new Audit version, which is higher than v$VE."
    }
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
    foreach ($M in @(@($Pub.Keys) | Sort-Object { $Want[$_] })) {
        Set-GPLink -Name $Pub[$M].Name -Target $OU -LinkEnabled $(if ($Want[$M]) { 'Yes' } else { 'No' }) -Server $Domain.PDC -ErrorAction Stop | Out-Null
    }
    foreach ($M in 'Audit', 'Enforce') {
        if (-not $Pub[$M]) { Add-WdacResult $R 'OK' "$M link" "'$(if ($M -eq 'Audit') { $Cfg.AuditGpoName } else { $Cfg.EnforceGpoName })' not published yet - nothing to link"; continue }
        $L = @((Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks | Where-Object { $_.DisplayName -eq $Pub[$M].Name }) | Select-Object -First 1
        $Ok = ($L -and [bool]$L.Enabled -eq $Want[$M])
        Add-WdacResult $R $(if ($Ok) { 'OK' } else { 'FAIL' }) "$M link" "$($Pub[$M].Name): enabled=$(if ($L) { $L.Enabled } else { '(not linked)' }) (was $($Before[$M])) - package v$($Pub[$M].Version)"
    }
    Add-WdacResult $R 'OK' 'Mode' "$OU is now in mode '$Mode'"
    if ($GpUpdate) {
        $Out = & gpupdate.exe /target:computer /force 2>&1
        Add-WdacResult $R $(if ($LASTEXITCODE -eq 0) { 'OK' } else { 'WARN' }) 'gpupdate (this computer)' (($Out | Where-Object { $_ -match '\S' }) -join ' ')
    }
    $Failed = 0
    Write-Host "Next: on an endpoint wait for the next refresh (or gpupdate /target:computer /force), give the task ~2 minutes, then .\5_GPO_validate_endpoint.ps1 -ExpectedMode $Mode$(if ($Mode -eq 'Audit') { '. Then, on the reference device: reboot, use every application, and run .\5_1_GPO_harvest_audit_events.ps1' })" -ForegroundColor Cyan
}
catch { Add-WdacResult $R 'FAIL' 'Set mode' $_.Exception.Message }
finally {
    $Failed = [math]::Max($Failed, (Write-WdacResults $R $Cfg "Set mode $Mode"))
    Stop-WdacTranscript
}
if ($Failed) { exit 1 }
