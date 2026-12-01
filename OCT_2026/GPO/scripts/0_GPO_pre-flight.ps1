# Step 0 - run on the WDAC REFERENCE device of the enclave (elevated, Windows PowerShell 5.1 or PowerShell 7).
# Read-only. Proves the reference device, the domain and your rights are ready before any GPO is created.
# Works in any domain and OU (enclave): the domain is read from AD, the OU must belong to it, and the policy must not name a
# user profile. FilePath rule folders are checked on this device (same image as the endpoints).
# Needs the policy kit in <WdacRoot>\Source: Base-Audit.xml + PolicyGuid.txt (+ SHA256SUMS.txt). Base-Enforce.xml is optional:
# 5_1_GPO_harvest_audit_events.ps1 writes it once a screening of the published Audit package is CLEAN.
param([string[]]$TargetOU)

. "$PSScriptRoot\WDAC-GPO-Common.ps1"
$Cfg = Initialize-WdacGpo -ScriptName '0_GPO_pre-flight' -Overrides @{ TargetOU = $TargetOU }
$R = New-WdacResults
Write-Host ''
Write-Host 'BEFORE YOU PROCEED: copy the policy kit (GPO\policy: Base-Audit.xml, PolicyGuid.txt, SHA256SUMS.txt) into' -ForegroundColor Yellow
Write-Host "  $($Cfg.SourceDir). The flow: 1 -Mode Audit, 2, 4, 3 Audit -> reboot, use every app -> 5_1 (until CLEAN) ->" -ForegroundColor Yellow
Write-Host '  1 -Mode Enforce, 2, 4, 3 Enforce.' -ForegroundColor Yellow
Write-Host ''
try {
    # ---------------------------------------------------------------- session and tools
    Add-WdacResult $R 'OK' 'Session' "Elevated as $([Security.Principal.WindowsIdentity]::GetCurrent().Name) on $env:COMPUTERNAME (PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition))"
    $CS = Get-CimInstance Win32_ComputerSystem
    if ($CS.PartOfDomain) { Add-WdacResult $R 'OK' 'Domain membership' $CS.Domain } else { Add-WdacResult $R 'FAIL' 'Domain membership' 'This computer is not domain joined' }
    foreach ($M in 'GroupPolicy', 'ActiveDirectory', 'ConfigCI') {
        try { Import-WdacModule $M; Add-WdacResult $R 'OK' "Module $M" 'loaded' }
        catch { Add-WdacResult $R 'FAIL' "Module $M" "$($_.Exception.Message) - install RSAT (elevated): dism.exe /Online /Add-Capability /CapabilityName:Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0 /CapabilityName:Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0" }
    }
    $Groups = @(whoami /groups /fo csv | ConvertFrom-Csv | ForEach-Object { $_.'Group Name' })
    $Rights = @($Groups | Where-Object { $_ -match '\\(Domain Admins|Enterprise Admins|Group Policy Creator Owners)$' })
    if ($Rights) { Add-WdacResult $R 'OK' 'GPO rights' ($Rights -join ', ') } else { Add-WdacResult $R 'WARN' 'GPO rights' 'Not in Domain Admins / Group Policy Creator Owners - creating and linking GPOs needs delegated rights' }

    # ---------------------------------------------------------------- domain, DCs, SYSVOL
    $Domain = Get-WdacDomainInfo
    Add-WdacResult $R 'OK' 'Domain' "$($Domain.DnsRoot) ($($Domain.NetBIOS)) - PDC emulator $($Domain.PDC)"
    foreach ($DC in @(Get-ADDomainController -Filter * -Server $Domain.PDC | Sort-Object HostName)) {
        $Path = "\\$($DC.HostName)\SYSVOL\$($Domain.DnsRoot)\Policies"
        if (Test-Path -LiteralPath $Path) { Add-WdacResult $R 'OK' "SYSVOL on $($DC.HostName)" "$Path reachable ($($DC.OperatingSystem))" } else { Add-WdacResult $R 'FAIL' "SYSVOL on $($DC.HostName)" "$Path not reachable" }
    }

    # ---------------------------------------------------------------- target OU and its members
    $OU = $null
    try {
        $OU = Resolve-WdacTargetOU $Cfg $Domain
        $OuObj = Get-ADOrganizationalUnit -Identity $OU -Server $Domain.PDC -ErrorAction Stop
        Add-WdacResult $R 'OK' 'Target OU' "$($OuObj.Name) - $OU (from $($Cfg.TargetOUFrom))"
        Add-WdacResult $R 'OK' 'GPO names' (Format-WdacGpoNames $Cfg)
        $Members = @(Get-ADComputer -SearchBase $OU -Filter * -Properties OperatingSystem, OperatingSystemVersion -Server $Domain.PDC)
        foreach ($C in $Members) {
            $Status = if ($C.OperatingSystem -match 'Windows 1[01] (Enterprise|Education|Pro)') { 'OK' } else { 'WARN' }
            Add-WdacResult $R $Status "OU member $($C.Name)" "$($C.OperatingSystem) $($C.OperatingSystemVersion)$(if ($Status -eq 'WARN') { ' - not a Windows client edition; the endpoint script will skip it' })"
        }
        if ($Members.Count -eq 0) { Add-WdacResult $R 'WARN' 'OU members' 'No computers in the OU yet' }
        $Links = @((Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks | ForEach-Object { "$($_.DisplayName) (enabled=$($_.Enabled))" })
        Add-WdacResult $R 'OK' 'GPOs linked to OU' $(if ($Links) { $Links -join '; ' } else { '(none)' })
    }
    catch { Add-WdacResult $R 'FAIL' 'Target OU' $(if ($OU) { "$OU : $($_.Exception.Message)" } else { $_.Exception.Message }) }
    if (-not $Cfg.AuditGpoName -or -not $Cfg.EnforceGpoName) { Add-WdacResult $R 'FAIL' 'GPO names' 'empty in GPO-Settings.psd1, and the target OU they are named after could not be resolved (row above)' }
    foreach ($Name in @($Cfg.AuditGpoName, $Cfg.EnforceGpoName | Where-Object { $_ })) {
        $G = Get-GPO -Name $Name -Server $Domain.PDC -ErrorAction SilentlyContinue
        Add-WdacResult $R 'OK' "GPO '$Name'" $(if ($G) { "exists ({$($G.Id)}) - 2_GPO_create_gpos.ps1 will UPDATE it" } else { 'does not exist yet - 2_GPO_create_gpos.ps1 will create it' })
    }

    # ---------------------------------------------------------------- the policy kit in <WdacRoot>\Source
    $GuidFile = Join-Path $Cfg.SourceDir 'PolicyGuid.txt'
    $AuditXml = Join-Path $Cfg.SourceDir 'Base-Audit.xml'
    $Guid = ''
    if (-not (Test-Path -LiteralPath $GuidFile) -or -not (Test-Path -LiteralPath $AuditXml)) { Add-WdacResult $R 'FAIL' 'Policy kit' "Missing $GuidFile or $AuditXml - copy the kit (GPO\policy: Base-Audit.xml, PolicyGuid.txt, SHA256SUMS.txt) into $($Cfg.SourceDir)" }
    else {
        $Guid = (Get-Content -LiteralPath $GuidFile -Raw).Trim()
        if ($Guid -notmatch '^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$') { Add-WdacResult $R 'FAIL' 'PolicyGuid.txt' "'$Guid' is not a {GUID}"; $Guid = '' }
    }
    if ($Guid) {
        $Doc = New-Object System.Xml.XmlDocument
        try { $Doc.Load($AuditXml) } catch { throw "STOP: $AuditXml is not a readable policy XML: $($_.Exception.Message)" }
        $S = $Doc.SiPolicy; $Opts = @($S.Rules.Rule.Option)
        if ($S.PolicyID -ieq $Guid -and $S.BasePolicyID -ieq $Guid -and $S.PolicyType -eq 'Base Policy') { Add-WdacResult $R 'OK' 'Base-Audit.xml' "Base policy $Guid v$($S.VersionEx), Multiple Policy Format" } else { Add-WdacResult $R 'FAIL' 'Base-Audit.xml' "PolicyID $($S.PolicyID) / BasePolicyID $($S.BasePolicyID) / $($S.PolicyType) do not match PolicyGuid.txt ($Guid)" }
        Add-WdacResult $R $(if ($Opts -contains 'Enabled:Audit Mode') { 'OK' } else { 'WARN' }) 'Base-Audit.xml mode' $(if ($Opts -contains 'Enabled:Audit Mode') { 'Audit Mode ON' } else { 'Audit Mode OFF in the kit base - step 1 -Mode Audit switches it ON in the package anyway' })
        $K = Test-WdacKitHash $AuditXml; Add-WdacResult $R $K.Status 'Kit baseline' $K.Detail
        Add-WdacResult $R $(if ($Opts -contains 'Enabled:Managed Installer') { 'OK' } else { 'WARN' }) 'Option 13 Managed Installer' $(if ($Opts -contains 'Enabled:Managed Installer') { 'ON (MECM / Intune)' } else { 'OFF' })
        # The packages go to every device in the OU, and the same policy may serve other domains: nothing may name a user profile
        foreach ($F in (Get-WdacPortabilityFindings $AuditXml)) { Add-WdacResult $R $F.Status $F.Check $F.Detail }
        # FilePath rule folders, checked on this device (built from the same image as the endpoints); option 18 decides what a
        # user-writable folder means (rule ignored, or rule honored for anyone who can write there)
        Add-WdacFolderCheckResults $R (& $WdacFilePathFolderCheck (Get-WdacFilePathRules $AuditXml)) 'This device' -ProtectionOff:(Test-WdacFilePathProtectionOff $Opts)

        # Files 5_1 writes (per enclave): report them, they are not needed yet
        foreach ($Name in 'Base-Audit-Merged.xml', 'Base-Enforce.xml') {
            $P = Join-Path $Cfg.SourceDir $Name
            if (-not (Test-Path -LiteralPath $P)) { Add-WdacResult $R 'OK' $Name 'not there yet - 5_1_GPO_harvest_audit_events.ps1 writes it'; continue }
            $D2 = New-Object System.Xml.XmlDocument
            try { $D2.Load($P) } catch { Add-WdacResult $R 'WARN' $Name "not a readable policy XML: $($_.Exception.Message)"; continue }
            $Same = ($D2.SiPolicy.PolicyID -ieq $Guid -and $D2.SiPolicy.BasePolicyID -ieq $Guid)
            Add-WdacResult $R $(if ($Same) { 'OK' } else { 'WARN' }) $Name "v$($D2.SiPolicy.VersionEx), Audit Mode $(if (@($D2.SiPolicy.Rules.Rule.Option) -contains 'Enabled:Audit Mode') { 'ON' } else { 'OFF' })$(if (-not $Same) { " - policy $($D2.SiPolicy.PolicyID), not $($Guid) - left over from another policy, step 1 will refuse it" })"
        }
        $H = Get-WdacLatestHarvest $Cfg
        Add-WdacResult $R 'OK' 'Last harvest' $(if ($H) { "$($H.Stamp): $($H.Result) - Audit v$($H.AuditPackage.Version) of $($H.PolicyGuid)" } else { "none in $($Cfg.HarvestRoot)" })

        # What the GPOs publish now, and what this device runs
        $Pub = Get-WdacPublishedPackages $Cfg
        if ($Cfg.PublishedError) { Add-WdacResult $R 'WARN' 'Published packages' "could not read the GPOs: $($Cfg.PublishedError)" }
        foreach ($M in 'Audit', 'Enforce') {
            if (-not $Pub[$M]) { Add-WdacResult $R 'OK' "Published $M package" 'none yet'; continue }
            Add-WdacResult $R $(if ($Pub[$M].Guid -ieq $Guid) { 'OK' } else { 'FAIL' }) "Published $M package" "v$($Pub[$M].Version) of $($Pub[$M].Guid) in '$($Pub[$M].Name)'$(if ($Pub[$M].Guid -ine $Guid) { " - not PolicyGuid.txt ($Guid): step 2 refuses to publish while a WDAC GPO carries another policy (devices would run both). Move the OU off that policy first (README 11.4), or point GPO-Settings.psd1 at the GPOs that carry $Guid" })"
        }
        $Plan = Get-WdacPackageVersions $Cfg $Guid $AuditXml 1
        Add-WdacResult $R 'OK' 'Next package version' "$($Plan.Versions[0]) - $($Plan.Basis); highest known v$($Plan.Highest) ($($Plan.Sources))"
        $AllPolicies = @((& "$env:SystemRoot\System32\CiTool.exe" --list-policies -json | ConvertFrom-Json).Policies)
        $Active = $AllPolicies | Where-Object { $_.PolicyID -ieq $Guid.Trim('{}') } | Select-Object -First 1
        $FromGpo = @(foreach ($M in 'Audit', 'Enforce') { if ($Active -and $Pub[$M] -and $Pub[$M].Guid -ieq $Guid -and "$($Pub[$M].Version)" -eq $Active.VersionString) { "$M GPO package" } })
        if ($Active -and $FromGpo) { Add-WdacResult $R 'OK' 'Reference device active policy' "$($Active.FriendlyName) v$($Active.VersionString), enforced $($Active.IsEnforced) - the published $($FromGpo -join ', ')" }
        elseif ($Active) { Add-WdacResult $R 'WARN' 'Reference device active policy' "$($Active.FriendlyName) v$($Active.VersionString) is not a published package version - 1 -Mode Audit builds above it" }
        else { Add-WdacResult $R 'OK' 'Reference device active policy' "policy $Guid is not active on this device yet" }
        $OtherBases = @($AllPolicies | Where-Object { -not $_.IsSystemPolicy -and $_.PolicyID -eq $_.BasePolicyID -and $_.PolicyID -ine $Guid.Trim('{}') -and $_.IsEnforced })
        foreach ($Ob in $OtherBases) { Add-WdacResult $R 'WARN' 'Other base policy' "$($Ob.FriendlyName) {$($Ob.PolicyID)} v$($Ob.VersionString) is also active: a file must pass every base policy - remove it once the GPO policy runs" }
        $DG = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
        $Km = [int]$DG.CodeIntegrityPolicyEnforcementStatus; $Um = [int]$DG.UsermodeCodeIntegrityPolicyEnforcementStatus
        Add-WdacResult $R $(if ($Km -eq 2 -and $Um -eq 2) { 'OK' } else { 'WARN' }) 'Reference device STIG' "$(Format-WdacStig $Km $Um)$(if (-not ($Km -eq 2 -and $Um -eq 2)) { ' - expected while the device runs Audit (harvest rounds); 2 / 2 after 3 -Mode Enforce' })"
        $Supp = @($AllPolicies | Where-Object { -not $_.IsSystemPolicy -and $_.BasePolicyID -ieq $Guid.Trim('{}') -and $_.PolicyID -ne $_.BasePolicyID })
        foreach ($Sp in $Supp) { Add-WdacResult $R 'OK' "Local supplemental $($Sp.FriendlyName)" "{$($Sp.PolicyID)} v$($Sp.VersionString) - NOT packaged unless passed to 1_GPO_build_packages.ps1 -SupplementalXml" }
    }

    # ---------------------------------------------------------------- CodeIntegrity log: 5_1 reads every 3076 since the last boot
    $Log = Get-WinEvent -ListLog 'Microsoft-Windows-CodeIntegrity/Operational' -ErrorAction Stop
    $LogMB = [math]::Round($Log.MaximumSizeInBytes / 1MB, 1)
    Add-WdacResult $R $(if ($Log.MaximumSizeInBytes -ge $Cfg.CILogSizeMB * 1MB) { 'OK' } else { 'WARN' }) 'CodeIntegrity log size' "$LogMB MB, $($Log.RecordCount) record(s)$(if ($Log.MaximumSizeInBytes -lt $Cfg.CILogSizeMB * 1MB) { " - below CILogSizeMB $($Cfg.CILogSizeMB): the endpoint script raises it when the first package arrives (or wevtutil sl Microsoft-Windows-CodeIntegrity/Operational /ms:$([int64]$Cfg.CILogSizeMB * 1MB))" })"
    $Build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
    Add-WdacResult $R $(if ($Build -ge 22621 -and (Test-Path "$env:SystemRoot\System32\CiTool.exe")) { 'OK' } else { 'FAIL' }) 'CiTool.exe / build' "build $Build"
}
catch { Add-WdacResult $R 'FAIL' 'Unexpected error' $_.Exception.Message }
finally {
    $Failed = Write-WdacResults $R $Cfg 'GPO pre-flight'
    Stop-WdacTranscript
}
if ($Failed) { exit 1 }
