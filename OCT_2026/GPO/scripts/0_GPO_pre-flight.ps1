<#
.SYNOPSIS
    Step 0 of the App Control (WDAC) GPO flow: a read-only pre-flight check of the reference device, the domain, the
    target OU, your rights and the policy kit, before any GPO is created.

.DESCRIPTION
    Run it on the WDAC reference device of the enclave: a domain-joined PAW in the target OU, built from the same image
    as the endpoints. It works in any domain and OU (enclave): the domain is read from Active Directory, the OU must
    belong to it, and the policy must not name a user profile.

    The script is read-only. It changes nothing in Active Directory, Group Policy, SYSVOL or the active App Control
    policy; it only writes its transcript and result CSV (and creates <GpoRoot>\Logs and <GpoRoot>\Packages if missing).
    It adds one OK / WARN / FAIL row per check:
      - Session and tools: elevation, domain membership, the GroupPolicy, ActiveDirectory and ConfigCI modules, and
        membership of Domain Admins, Enterprise Admins or Group Policy Creator Owners (WARN when none of them).
      - Domain: DNS and NetBIOS name, PDC emulator, and the SYSVOL Policies folder on every domain controller.
      - Target OU: from -TargetOU, else TargetOU in GPO-Settings.psd1, else the OU of this computer. It must be an OU of
        this domain. Every computer in it is listed with its OS (not a Windows client edition = WARN), then the GPOs
        linked to it and whether the Audit and Enforce GPOs exist yet (step 2 creates or updates them).
      - Policy kit in <WdacRoot>\Source: PolicyGuid.txt and Base-Audit.xml (same GUID, base policy, Audit Mode, kit hash
        from SHA256SUMS.txt, option 13), the portability gate (no rule may name a user profile) and the FilePath rule
        folders on this device, worded for option 18.
      - Base-Audit-Merged.xml and Base-Enforce.xml (written later by 5_1_GPO_harvest_audit_events.ps1; Base-Enforce.xml
        only after a CLEAN screening) and the last harvest record.
      - The packages both GPOs publish now (another policy GUID than PolicyGuid.txt = FAIL, because step 2 would refuse
        to publish), the next package version, this device's active policy, any other active base policy, local
        supplementals, and the STIG status (V-243450 / V-243451) from Win32_DeviceGuard.
      - The CodeIntegrity log size against CILogSizeMB, and CiTool.exe on build 22621 or later.

    Results: a transcript and a result CSV in <GpoRoot>\Logs, the summary line 'GPO pre-flight: PASSED' (or 'PASSED with
    N warning(s)' / 'FAILED'), and exit code 1 when any row is FAIL.

.PARAMETER TargetOU
    Distinguished name of the target OU, for example 'OU=PAW Workstations,DC=example,DC=mil'. Overrides TargetOU in
    GPO-Settings.psd1. Default: empty = the OU that holds this computer's account (read on the PDC emulator). It must
    be an OU of this computer's domain, not a container such as CN=Computers. Quote it when an OU name contains a space;
    a DN typed without quotes arrives split at its commas and is joined again.

.EXAMPLE
    .\0_GPO_pre-flight.ps1
    Checks the reference device, the domain and the kit against the OU of this computer (or TargetOU in GPO-Settings.psd1).

.EXAMPLE
    .\0_GPO_pre-flight.ps1 -TargetOU 'OU=PAW Workstations,DC=example,DC=mil'
    Runs the same checks against the named OU, which must be an OU of this computer's domain.

.OUTPUTS
    <GpoRoot>\Logs\0_GPO_pre-flight-<yyyyMMdd-HHmmss>.log (transcript) and .csv (Status, Check, Detail).
    Exit code 1 when any check is FAIL.

.NOTES
    File:      0_GPO_pre-flight.ps1
    Step:      0 of the GPO flow (pre-flight, read-only)
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-10-23
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated, a domain-joined Windows 11 22H2+ device (CiTool.exe),
               RSAT GroupPolicy and ActiveDirectory modules, ConfigCI (inbox), the policy kit in <WdacRoot>\Source.
               Dot-sources WDAC-GPO-Common.ps1 (which loads WDAC-Version.ps1 and WDAC-Confirm.ps1).
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/GPO/scripts)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md
#>

param([string[]]$TargetOU)

# Shared helpers. Initialize-WdacGpo stops unless elevated, reads GPO-Settings.psd1 (+ -TargetOU) and starts the transcript
. "$PSScriptRoot\WDAC-GPO-Common.ps1"
$Cfg = Initialize-WdacGpo -ScriptName '0_GPO_pre-flight' -Overrides @{ TargetOU = $TargetOU }
$R = New-WdacResults
# Reminder of where the kit goes and of the run order, before any check
Write-Host ''
Write-Host 'BEFORE YOU PROCEED: copy the policy kit (GPO\policy: Base-Audit.xml, PolicyGuid.txt, SHA256SUMS.txt) into' -ForegroundColor Yellow
Write-Host "  $($Cfg.SourceDir). The flow: 1 -Mode Audit, 2, 4, 3 Audit -> reboot, use every app -> 5_1 (until CLEAN) ->" -ForegroundColor Yellow
Write-Host '  1 -Mode Enforce, 2, 4, 3 Enforce.' -ForegroundColor Yellow
Write-Host ''
# Every check adds a row; an unexpected error becomes a FAIL row and the finally block still writes the results
try {
    # ---------------------------------------------------------------- session and tools
    Add-WdacResult $R 'OK' 'Session' "Elevated as $([Security.Principal.WindowsIdentity]::GetCurrent().Name) on $env:COMPUTERNAME (PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition))"
    $CS = Get-CimInstance Win32_ComputerSystem
    if ($CS.PartOfDomain) { Add-WdacResult $R 'OK' 'Domain membership' $CS.Domain } else { Add-WdacResult $R 'FAIL' 'Domain membership' 'This computer is not domain joined' }
    foreach ($M in 'GroupPolicy', 'ActiveDirectory', 'ConfigCI') {
        try { Import-WdacModule $M; Add-WdacResult $R 'OK' "Module $M" 'loaded' }
        catch { Add-WdacResult $R 'FAIL' "Module $M" "$($_.Exception.Message) - install RSAT (elevated): dism.exe /Online /Add-Capability /CapabilityName:Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0 /CapabilityName:Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0" }
    }
    # GPO rights from the groups in this logon token (whoami); only a WARN, because delegated rights may be enough
    $Groups = @(whoami /groups /fo csv | ConvertFrom-Csv | ForEach-Object { $_.'Group Name' })
    $Rights = @($Groups | Where-Object { $_ -match '\\(Domain Admins|Enterprise Admins|Group Policy Creator Owners)$' })
    if ($Rights) { Add-WdacResult $R 'OK' 'GPO rights' ($Rights -join ', ') } else { Add-WdacResult $R 'WARN' 'GPO rights' 'Not in Domain Admins / Group Policy Creator Owners - creating and linking GPOs needs delegated rights' }

    # ---------------------------------------------------------------- domain, DCs, SYSVOL
    $Domain = Get-WdacDomainInfo
    Add-WdacResult $R 'OK' 'Domain' "$($Domain.DnsRoot) ($($Domain.NetBIOS)) - PDC emulator $($Domain.PDC)"
    # Endpoints read the payload from whichever DC answers, so SYSVOL must be reachable on every one of them
    foreach ($DC in @(Get-ADDomainController -Filter * -Server $Domain.PDC | Sort-Object HostName)) {
        $Path = "\\$($DC.HostName)\SYSVOL\$($Domain.DnsRoot)\Policies"
        if (Test-Path -LiteralPath $Path) { Add-WdacResult $R 'OK' "SYSVOL on $($DC.HostName)" "$Path reachable ($($DC.OperatingSystem))" } else { Add-WdacResult $R 'FAIL' "SYSVOL on $($DC.HostName)" "$Path not reachable" }
    }

    # ---------------------------------------------------------------- target OU and its members
    $OU = $null
    try {
        # Stops on an OU of another domain or a container (caught below as a FAIL row); also names empty GPO names after the OU
        $OU = Resolve-WdacTargetOU $Cfg $Domain
        $OuObj = Get-ADOrganizationalUnit -Identity $OU -Server $Domain.PDC -ErrorAction Stop
        Add-WdacResult $R 'OK' 'Target OU' "$($OuObj.Name) - $OU (from $($Cfg.TargetOUFrom))"
        Add-WdacResult $R 'OK' 'GPO names' (Format-WdacGpoNames $Cfg)
        # Every computer in the OU gets the policy; @() keeps .Count right for zero or one computer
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
    # Empty GPO names are named after the OU, so an OU that could not be resolved leaves them empty
    if (-not $Cfg.AuditGpoName -or -not $Cfg.EnforceGpoName) { Add-WdacResult $R 'FAIL' 'GPO names' 'empty in GPO-Settings.psd1, and the target OU they are named after could not be resolved (row above)' }
    foreach ($Name in @($Cfg.AuditGpoName, $Cfg.EnforceGpoName | Where-Object { $_ })) {
        $G = Get-GPO -Name $Name -Server $Domain.PDC -ErrorAction SilentlyContinue
        Add-WdacResult $R 'OK' "GPO '$Name'" $(if ($G) { "exists ({$($G.Id)}) - 2_GPO_create_gpos.ps1 will UPDATE it" } else { 'does not exist yet - 2_GPO_create_gpos.ps1 will create it' })
    }

    # ---------------------------------------------------------------- the policy kit in <WdacRoot>\Source
    $GuidFile = Join-Path $Cfg.SourceDir 'PolicyGuid.txt'
    $AuditXml = Join-Path $Cfg.SourceDir 'Base-Audit.xml'
    $Guid = ''
    # PolicyGuid.txt must hold a {GUID}; without one every policy check below is skipped (the FAIL row says why)
    if (-not (Test-Path -LiteralPath $GuidFile) -or -not (Test-Path -LiteralPath $AuditXml)) { Add-WdacResult $R 'FAIL' 'Policy kit' "Missing $GuidFile or $AuditXml - copy the kit (GPO\policy: Base-Audit.xml, PolicyGuid.txt, SHA256SUMS.txt) into $($Cfg.SourceDir)" }
    else {
        $Guid = (Get-Content -LiteralPath $GuidFile -Raw).Trim()
        if ($Guid -notmatch '^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$') { Add-WdacResult $R 'FAIL' 'PolicyGuid.txt' "'$Guid' is not a {GUID}"; $Guid = '' }
    }
    if ($Guid) {
        $Doc = New-Object System.Xml.XmlDocument
        try { $Doc.Load($AuditXml) } catch { throw "STOP: $AuditXml is not a readable policy XML: $($_.Exception.Message)" }
        $S = $Doc.SiPolicy; $Opts = @($S.Rules.Rule.Option)
        # The kit base must be a base policy of exactly the kit GUID (PolicyID = BasePolicyID)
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
        # The version step 1 would build now: today's YYYY.MM.DD.N, above every version known for this GUID
        $Plan = Get-WdacPackageVersions $Cfg $Guid $AuditXml 1
        Add-WdacResult $R 'OK' 'Next package version' "$($Plan.Versions[0]) - $($Plan.Basis); highest known v$($Plan.Highest) ($($Plan.Sources))"
        # CiTool lists policy IDs without braces; the active version is OK only when a GPO publishes exactly that version
        $AllPolicies = @((& "$env:SystemRoot\System32\CiTool.exe" --list-policies -json | ConvertFrom-Json).Policies)
        $Active = $AllPolicies | Where-Object { $_.PolicyID -ieq $Guid.Trim('{}') } | Select-Object -First 1
        $FromGpo = @(foreach ($M in 'Audit', 'Enforce') { if ($Active -and $Pub[$M] -and $Pub[$M].Guid -ieq $Guid -and "$($Pub[$M].Version)" -eq $Active.VersionString) { "$M GPO package" } })
        if ($Active -and $FromGpo) { Add-WdacResult $R 'OK' 'Reference device active policy' "$($Active.FriendlyName) v$($Active.VersionString), enforced $($Active.IsEnforced) - the published $($FromGpo -join ', ')" }
        elseif ($Active) { Add-WdacResult $R 'WARN' 'Reference device active policy' "$($Active.FriendlyName) v$($Active.VersionString) is not a published package version - 1 -Mode Audit builds above it" }
        else { Add-WdacResult $R 'OK' 'Reference device active policy' "policy $Guid is not active on this device yet" }
        # Another enforced custom base policy intersects with this one (a file must pass both)
        $OtherBases = @($AllPolicies | Where-Object { -not $_.IsSystemPolicy -and $_.PolicyID -eq $_.BasePolicyID -and $_.PolicyID -ine $Guid.Trim('{}') -and $_.IsEnforced })
        foreach ($Ob in $OtherBases) { Add-WdacResult $R 'WARN' 'Other base policy' "$($Ob.FriendlyName) {$($Ob.PolicyID)} v$($Ob.VersionString) is also active: a file must pass every base policy - remove it once the GPO policy runs" }
        # STIG: kernel (V-243450) and user mode (V-243451) code integrity, 0 OFF / 1 AUDIT / 2 ENFORCING; only 2 / 2 is OK
        $DG = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
        $Km = [int]$DG.CodeIntegrityPolicyEnforcementStatus; $Um = [int]$DG.UsermodeCodeIntegrityPolicyEnforcementStatus
        Add-WdacResult $R $(if ($Km -eq 2 -and $Um -eq 2) { 'OK' } else { 'WARN' }) 'Reference device STIG' "$(Format-WdacStig $Km $Um)$(if (-not ($Km -eq 2 -and $Um -eq 2)) { ' - expected while the device runs Audit (harvest rounds); 2 / 2 after 3 -Mode Enforce' })"
        # Local supplementals of this base are reported only: the GPO packages do not carry them
        $Supp = @($AllPolicies | Where-Object { -not $_.IsSystemPolicy -and $_.BasePolicyID -ieq $Guid.Trim('{}') -and $_.PolicyID -ne $_.BasePolicyID })
        foreach ($Sp in $Supp) { Add-WdacResult $R 'OK' "Local supplemental $($Sp.FriendlyName)" "{$($Sp.PolicyID)} v$($Sp.VersionString) - NOT packaged unless passed to 1_GPO_build_packages.ps1 -SupplementalXml" }
    }

    # ---------------------------------------------------------------- CodeIntegrity log: 5_1 reads every 3076 since the last boot
    $Log = Get-WinEvent -ListLog 'Microsoft-Windows-CodeIntegrity/Operational' -ErrorAction Stop
    $LogMB = [math]::Round($Log.MaximumSizeInBytes / 1MB, 1)
    Add-WdacResult $R $(if ($Log.MaximumSizeInBytes -ge $Cfg.CILogSizeMB * 1MB) { 'OK' } else { 'WARN' }) 'CodeIntegrity log size' "$LogMB MB, $($Log.RecordCount) record(s)$(if ($Log.MaximumSizeInBytes -lt $Cfg.CILogSizeMB * 1MB) { " - below CILogSizeMB $($Cfg.CILogSizeMB): the endpoint script raises it when the first package arrives (or wevtutil sl Microsoft-Windows-CodeIntegrity/Operational /ms:$([int64]$Cfg.CILogSizeMB * 1MB))" })"
    # Multiple-policy .cip files are deployed with CiTool.exe, which Windows 11 22H2 (build 22621) introduced
    $Build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
    Add-WdacResult $R $(if ($Build -ge 22621 -and (Test-Path "$env:SystemRoot\System32\CiTool.exe")) { 'OK' } else { 'FAIL' }) 'CiTool.exe / build' "build $Build"
}
catch { Add-WdacResult $R 'FAIL' 'Unexpected error' $_.Exception.Message }
finally {
    # Print the table, write the CSV and close the transcript; $Failed = the number of FAIL rows
    $Failed = Write-WdacResults $R $Cfg 'GPO pre-flight'
    Stop-WdacTranscript
}
# Exit code 1 for automation when any check failed
if ($Failed) { exit 1 }
