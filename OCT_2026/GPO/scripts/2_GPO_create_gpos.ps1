<#
.SYNOPSIS
    Step 2 of the App Control (WDAC) GPO flow: publishes the package step 1 built for one mode into that mode's GPO
    (creating the GPO if needed) and links it to the target OU, DISABLED the first time.

.DESCRIPTION
    Run it on the reference device as a Domain Admin, or as a Group Policy Creator Owner with the right to link GPOs on
    the target OU. Only the GPO of -Mode is created or updated (updated = a new package published to it); the other GPO
    is only read. Nothing reaches an endpoint until 3_GPO_set_mode.ps1 enables a link - except that a GPO whose link is
    already enabled delivers the new version at the next refresh (the confirmation says so).

    Before anything changes (each failure is a STOP with nothing changed):
      - the target OU (from -TargetOU, GPO-Settings.psd1 or the OU of this computer) is an OU of this domain and exists
        on the PDC emulator;
      - the package folder holds a manifest.json of this mode, and every policy file in it matches its SHA-256;
      - the other mode's published package carries the same policy GUID, and an Enforce package is above the published
        Audit version (a new Audit package that is not below the published Enforce is only a WARN: build a new Enforce
        package before 3_GPO_set_mode.ps1 -Mode Enforce);
      - this mode's GPO does not already publish another policy GUID (devices would keep the old base policy and add
        this one, and two base policies intersect; README 11.4).

    Then it shows the change in yellow and asks 'Continue? [Y/N]' (-NoConfirm skips the prompt; a non-interactive session
    without it stops). On Y, in AD and in the GPO's SYSVOL folder on the PDC emulator:
      - GPO status UserSettingsDisabled, and Registry.pol 'Always wait for the network at computer startup and logon'
        (SyncForegroundPolicy = 1);
      - Machine\Scripts\Startup\WDAC\: the package files ({PolicyGUID}.cip, manifest.json, Deploy-WDACPolicy.ps1),
        replacing whatever an earlier publish left;
      - Machine\Scripts\scripts.ini (UTF-16 LE), startup script: powershell.exe -NoProfile -NonInteractive
        -ExecutionPolicy Bypass -File \\<domain>\SysVol\<domain>\Policies\{GPO}\Machine\Scripts\Startup\WDAC\
        Deploy-WDACPolicy.ps1 -Mode <Mode> -NoConfirm;
      - Machine\Preferences\ScheduledTasks\ScheduledTasks.xml: GPP task WDAC-GPO-Deploy-<Mode> (action Replace, runs as
        SYSTEM, 1 minute after Group Policy creates it and every TaskIntervalHours, removed when the GPO no longer applies);
      - the client-side extensions in gPCMachineExtensionNames, and the computer version raised in AD and GPT.INI;
      - a link to the target OU, DISABLED, when there is none (an existing link is left as it is).

    Results: a transcript, a result CSV and GPO-Inventory.json in <GpoRoot>\Logs, the summary
    'GPO create / update: PASSED', and exit code 1 on a STOP or any FAIL row.

.PARAMETER Mode
    Required. Audit or Enforce: which package to publish, and into which GPO.

.PARAMETER PackagePath
    Package folder built by step 1 (<GpoRoot>\Packages\<stamp>); its <Mode> subfolder is published. Default: the folder
    recorded in Packages\latest-<Mode>.txt (the last package of that mode built on this device).

.PARAMETER TargetOU
    Distinguished name of the target OU, for example 'OU=PAW Workstations,DC=example,DC=mil'. Default: TargetOU in
    GPO-Settings.psd1, else the OU of this computer. It must be an OU of this domain; quote it when a name has a space.

.PARAMETER AuditGpoName
    Name of the Audit GPO. Default: AuditGpoName in GPO-Settings.psd1, else '<OU name> - AppControl Audit'.

.PARAMETER EnforceGpoName
    Name of the Enforce GPO. Default: EnforceGpoName in GPO-Settings.psd1, else '<OU name> - AppControl Enforce'. It must
    differ from the Audit GPO name.

.PARAMETER TaskIntervalHours
    How often, in hours, the GPP scheduled task re-runs the endpoint script. Default (or 0): TaskIntervalHours in
    GPO-Settings.psd1, else 4.

.PARAMETER NoConfirm
    Skips the Y/N confirmation before the GPO is created or updated (automation). The change is still shown and
    transcribed. Default: ask.

.EXAMPLE
    .\2_GPO_create_gpos.ps1 -Mode Audit
    Publishes the Audit package step 1 built last (Packages\latest-Audit.txt) to the Audit GPO, after a Y/N prompt.

.EXAMPLE
    .\2_GPO_create_gpos.ps1 -Mode Enforce
    Publishes the Enforce package (Packages\latest-Enforce.txt); stops when it is not above the published Audit version.

.EXAMPLE
    .\2_GPO_create_gpos.ps1 -Mode Audit -PackagePath 'C:\WDAC\GPO\Packages\20261201-091500' -TargetOU 'OU=PAW Workstations,DC=example,DC=mil'
    Publishes a specific Audit package for a named OU.

.EXAMPLE
    .\2_GPO_create_gpos.ps1 -Mode Audit -NoConfirm
    Publishes without the Y/N prompt (automation); the change is still shown and logged.

.OUTPUTS
    <GpoRoot>\Logs\2_GPO_create_gpos-<yyyyMMdd-HHmmss>.log (transcript) and .csv (Status, Check, Detail), and
    <GpoRoot>\Logs\GPO-Inventory.json (both WDAC GPOs, their IDs, SYSVOL paths and published versions).
    Exit code 1 on a STOP or any FAIL row.

.NOTES
    File:      2_GPO_create_gpos.ps1
    Step:      2 of the GPO flow (publish a package to the Audit or Enforce GPO)
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-10-23
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated, RSAT GroupPolicy and ActiveDirectory modules, rights to
               create, edit and link GPOs on the target OU, write access to SYSVOL on the PDC emulator.
               Dot-sources WDAC-GPO-Common.ps1 (which loads WDAC-Version.ps1 and WDAC-Confirm.ps1).
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/GPO/scripts)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md
#>

param(
    [Parameter(Mandatory)][ValidateSet('Audit', 'Enforce')][string]$Mode,
    [string]$PackagePath,
    [string[]]$TargetOU,
    [string]$AuditGpoName,
    [string]$EnforceGpoName,
    [int]$TaskIntervalHours,
    # Skip the Y/N confirmation before the GPO of -Mode is created / updated (automation); default: ask
    [switch]$NoConfirm
)

# Shared helpers. Initialize-WdacGpo stops unless elevated, merges GPO-Settings.psd1 with the parameters given (an empty or 0
# value keeps the setting) and starts the transcript
. "$PSScriptRoot\WDAC-GPO-Common.ps1"
$Cfg = Initialize-WdacGpo -ScriptName '2_GPO_create_gpos' -Overrides @{ TargetOU = $TargetOU; AuditGpoName = $AuditGpoName; EnforceGpoName = $EnforceGpoName; TaskIntervalHours = $TaskIntervalHours }
$R = New-WdacResults
# Stays 1 (exit 1) unless the try block runs to its last line
$Failed = 1
# Client-side extensions used (GPMC format): GPP core, Registry, Scripts, GPP Scheduled Tasks
$Cse = @(
    '[{00000000-0000-0000-0000-000000000000}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]'
    '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]'
    '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]'
    '[{AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]'
)
try {
    # Every AD and SYSVOL read and write below goes to the PDC emulator of this computer's domain
    Import-WdacModule GroupPolicy; Import-WdacModule ActiveDirectory
    $Domain = Get-WdacDomainInfo
    # Resolve-WdacTargetOU stops on an OU of another domain or a container; the OU must also exist
    $OU = Resolve-WdacTargetOU $Cfg $Domain
    try { Get-ADOrganizationalUnit -Identity $OU -Server $Domain.PDC -ErrorAction Stop | Out-Null }
    catch { throw "STOP: target OU '$OU' (from $($Cfg.TargetOUFrom)) was not found on $($Domain.PDC): $("$($_.Exception.Message)".TrimEnd('.')). Check the distinguished name (put it in quotes after -TargetOU). Nothing was changed." }
    # Default package: the folder step 1 recorded in Packages\latest-<Mode>.txt
    if (-not $PackagePath) {
        $PackagePath = Get-WdacLatestPackage $Cfg $Mode
        if (-not $PackagePath) { throw "STOP: no $Mode package yet (Packages\latest-$Mode.txt). Run 1_GPO_build_packages.ps1 -Mode $Mode first. Nothing was changed." }
    }
    $Name = if ($Mode -eq 'Audit') { $Cfg.AuditGpoName } else { $Cfg.EnforceGpoName }
    $Other = if ($Mode -eq 'Audit') { 'Enforce' } else { 'Audit' }
    # Publish only an intact package: a manifest of this mode, and every policy file present with its recorded SHA-256
    $Src = Join-Path $PackagePath $Mode
    $Man = Read-WdacManifest $Src
    if (-not $Man -or $Man.Mode -ne $Mode) { throw "STOP: $Src has no $Mode manifest.json. Run 1_GPO_build_packages.ps1 -Mode $Mode. Nothing was changed." }
    foreach ($P in @($Man.Policies)) {
        $F = Join-Path $Src $P.File
        if (-not (Test-Path -LiteralPath $F)) { throw "STOP: $F is missing from the package. Rebuild it with 1_GPO_build_packages.ps1 -Mode $Mode. Nothing was changed." }
        if ((Get-FileHash -LiteralPath $F -Algorithm SHA256).Hash -ne $P.Sha256) { throw "STOP: $($P.File) in $Src does not match its manifest hash. Rebuild it with 1_GPO_build_packages.ps1 -Mode $Mode. Nothing was changed." }
    }
    # The base policy's version and GUID drive the order and GUID checks below
    $Base = @($Man.Policies | Where-Object { $_.Type -eq 'Base' }) | Select-Object -First 1
    $Version = [version]$Base.Version
    Add-WdacResult $R 'OK' 'Inputs' "$Mode package $Src (v$Version) | OU $OU ($($Cfg.TargetOUFrom)) | PDC $($Domain.PDC) | task every $($Cfg.TaskIntervalHours) h | GPOs $(Format-WdacGpoNames $Cfg)"

    # The other mode's published package: Enforce must stay above Audit, or devices in Audit would never move to Enforce
    $OtherPub = Get-WdacPublishedPackage $Cfg $Domain $Other
    $Order = ''
    if ($OtherPub) {
        if ($OtherPub.Guid -ine $Base.PolicyGuid) { throw "STOP: '$($OtherPub.Name)' publishes policy $($OtherPub.Guid), this $Mode package is policy $($Base.PolicyGuid) - both GPOs must carry the same policy. Nothing was changed." }
        if ($Mode -eq 'Enforce' -and $Version -le $OtherPub.Version) { throw "STOP: Enforce v$Version is not above the published Audit v$($OtherPub.Version) - devices that run the Audit version would ignore it. Build a new Enforce package (1_GPO_build_packages.ps1 -Mode Enforce). Nothing was changed." }
        # A new Audit round above the published Enforce is allowed (WARN): Enforce must be rebuilt before it is enabled
        if ($Mode -eq 'Audit' -and $Version -ge $OtherPub.Version) { $Order = "The published Enforce v$($OtherPub.Version) is now OLDER than this Audit v${Version}: before 3_GPO_set_mode.ps1 -Mode Enforce, screen with 5_1 and build a new Enforce package." }
    }
    if ($Order) { Add-WdacResult $R 'WARN' 'Version order' $Order }

    # Confirm before anything in the domain changes: an enabled link delivers the new version to every device in the OU
    $LinkNow = @((Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks | Where-Object { $_.DisplayName -eq $Name }) | Select-Object -First 1
    $Pub = Get-WdacPublishedPackage $Cfg $Domain $Mode
    # A different policy GUID in this GPO: the endpoint script never removes a policy, so devices would keep the old base policy
    # AND add this one - two base policies intersect (a file must pass both). Move the OU off the old policy first.
    if ($Pub -and $Pub.Guid -ine $Base.PolicyGuid) { throw "STOP: '$Name' publishes policy $($Pub.Guid) (v$($Pub.Version)), this package is policy $($Base.PolicyGuid). Devices would keep $($Pub.Guid) and add $($Base.PolicyGuid): two base policies intersect. Move the OU off the old policy first (README 11.4: 6_GPO_rollback.ps1 -Action DisableLinks, -Action RemovePolicy on every device, -Action RemoveGpos), or point GPO-Settings.psd1 at the GPOs that carry $($Base.PolicyGuid). Nothing was changed." }
    # N, or a non-interactive session without -NoConfirm, throws here: nothing in the domain has changed yet
    Confirm-WdacChange -NoConfirm:$NoConfirm -Action "publish $Mode v$Version to '$Name'$(if ($Pub) { " (replaces v$($Pub.Version))" })" -Detail @(
        "Target OU: $OU - from $($Cfg.TargetOUFrom) (a link that does not exist yet is created DISABLED)",
        "GPO names: $(Format-WdacGpoNames $Cfg) - only '$Name' is created or updated",
        $(if ($LinkNow -and $LinkNow.Enabled) { "The '$Name' link is ENABLED: every device in the OU applies $Mode v$Version at the next policy refresh, at boot, or within $($Cfg.TaskIntervalHours) h." } else { "The '$Name' link is not enabled: nothing reaches a device until 3_GPO_set_mode.ps1 -Mode $Mode." }),
        $Order
    )

    # ------------------------------------------------------------ GPO object
    $Gpo = Get-GPO -Name $Name -Server $Domain.PDC -ErrorAction SilentlyContinue
    if (-not $Gpo) {
        $Gpo = New-GPO -Name $Name -Server $Domain.PDC -Comment "App Control for Business (multiple policy format) - $Mode mode. Managed by C:\WDAC\GPO\scripts; deploys with CiTool.exe via startup script + scheduled task." -ErrorAction Stop
        Add-WdacResult $R 'OK' "$Mode GPO" "created '$Name' {$($Gpo.Id)}"
    }
    else { Add-WdacResult $R 'OK' "$Mode GPO" "updating existing '$Name' {$($Gpo.Id)}" }
    # Computer settings only: setting GpoStatus on the GPO object updates the GPO in the domain
    $Gpo.GpoStatus = 'UserSettingsDisabled'
    # 'Always wait for the network at computer startup and logon', so the startup script can reach SYSVOL
    Set-GPRegistryValue -Name $Name -Server $Domain.PDC -Key 'HKLM\Software\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon' -ValueName 'SyncForegroundPolicy' -Type DWord -Value 1 -ErrorAction Stop | Out-Null
    $Paths = Get-WdacGpoPaths $Gpo.Id $Domain
    $Machine = Join-Path $Paths.SysvolPdc 'Machine'
    # A new GPO's SYSVOL folder can appear with a delay: wait up to 60 s for Machine\, then create it
    for ($i = 0; $i -lt 30 -and -not (Test-Path -LiteralPath $Machine); $i++) { Start-Sleep -Seconds 2 }
    if (-not (Test-Path -LiteralPath $Machine)) { New-Item -Path $Machine -ItemType Directory -Force | Out-Null }

    # ------------------------------------------------------------ payload (replace whatever an earlier publish left)
    $Payload = Join-Path $Paths.SysvolPdc $Paths.PayloadRel
    if (Test-Path -LiteralPath $Payload) { Get-ChildItem -LiteralPath $Payload -File | Remove-Item -Force }
    New-Item -Path $Payload -ItemType Directory -Force | Out-Null
    Get-ChildItem -LiteralPath $Src -File | Copy-Item -Destination $Payload -Force
    # Endpoints start the script through the domain namespace (\\<domain>\SysVol\...), not from one DC
    $ScriptUnc = Join-Path (Join-Path $Paths.SysvolDomain $Paths.PayloadRel) 'Deploy-WDACPolicy.ps1'
    # -NoConfirm: SYSTEM has no console to answer the deployment script's Y/N prompt
    $PsArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ScriptUnc`" -Mode $Mode -NoConfirm"

    # ------------------------------------------------------------ startup script (scripts.ini is UTF-16 LE, as GPMC writes it)
    $Ini = Join-Path $Machine 'Scripts\scripts.ini'
    $IniText = "`r`n[Startup]`r`n0CmdLine=powershell.exe`r`n0Parameters=$PsArgs`r`n"
    [IO.File]::WriteAllText($Ini, $IniText, [Text.Encoding]::Unicode)

    # ------------------------------------------------------------ GPP scheduled task
    $TaskName = "WDAC-GPO-Deploy-$Mode"
    # XML-escapes the values placed in the task XML (author, description, arguments)
    $Esc = { param($s) [System.Security.SecurityElement]::Escape($s) }
    $Changed = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    # Task XML below: action R (Replace), removePolicy=1 (GPP deletes the task when the GPO stops applying), SYSTEM.
    # Triggers: 1 minute after GPP registers the task, and from local midnight today every TaskIntervalHours.
    $Start = (Get-Date).Date.ToString('yyyy-MM-ddTHH:mm:ss')
    $TaskXml = @"
<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}">
  <TaskV2 clsid="{D8896631-B747-47a7-84A6-C155337F3BC8}" name="$TaskName" image="2" changed="$Changed" uid="{$([guid]::NewGuid().ToString().ToUpper())}" userContext="0" removePolicy="1">
    <Properties action="R" name="$TaskName" runAs="NT AUTHORITY\System" logonType="S4U">
      <Task version="1.3">
        <RegistrationInfo>
          <Author>$(& $Esc ([Security.Principal.WindowsIdentity]::GetCurrent().Name))</Author>
          <Description>$(& $Esc "App Control for Business ($Mode): deploys the policy in '$Name' with CiTool.exe when the GPO carries a newer version. Managed by C:\WDAC\GPO\scripts.")</Description>
        </RegistrationInfo>
        <Principals>
          <Principal id="Author">
            <UserId>NT AUTHORITY\System</UserId>
            <LogonType>S4U</LogonType>
            <RunLevel>HighestAvailable</RunLevel>
          </Principal>
        </Principals>
        <Settings>
          <IdleSettings>
            <Duration>PT10M</Duration>
            <WaitTimeout>PT1H</WaitTimeout>
            <StopOnIdleEnd>false</StopOnIdleEnd>
            <RestartOnIdle>false</RestartOnIdle>
          </IdleSettings>
          <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
          <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
          <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
          <AllowHardTerminate>true</AllowHardTerminate>
          <StartWhenAvailable>true</StartWhenAvailable>
          <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
          <AllowStartOnDemand>true</AllowStartOnDemand>
          <Enabled>true</Enabled>
          <Hidden>false</Hidden>
          <RunOnlyIfIdle>false</RunOnlyIfIdle>
          <WakeToRun>false</WakeToRun>
          <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
          <Priority>7</Priority>
        </Settings>
        <Triggers>
          <RegistrationTrigger>
            <Enabled>true</Enabled>
            <Delay>PT1M</Delay>
          </RegistrationTrigger>
          <TimeTrigger>
            <StartBoundary>$Start</StartBoundary>
            <Enabled>true</Enabled>
            <Repetition>
              <Interval>PT$($Cfg.TaskIntervalHours)H</Interval>
              <StopAtDurationEnd>false</StopAtDurationEnd>
            </Repetition>
          </TimeTrigger>
        </Triggers>
        <Actions Context="Author">
          <Exec>
            <Command>%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe</Command>
            <Arguments>$(& $Esc $PsArgs)</Arguments>
          </Exec>
        </Actions>
      </Task>
    </Properties>
  </TaskV2>
</ScheduledTasks>
"@
    $TaskDir = Join-Path $Machine 'Preferences\ScheduledTasks'
    New-Item -Path $TaskDir -ItemType Directory -Force | Out-Null
    # .NET writer: UTF-8 without a BOM in both editions (Set-Content -Encoding UTF8 adds a BOM in Windows PowerShell 5.1)
    [IO.File]::WriteAllText((Join-Path $TaskDir 'ScheduledTasks.xml'), $TaskXml, (New-Object Text.UTF8Encoding($false)))

    # ------------------------------------------------------------ register the CSEs and raise the version
    $AdObj = Get-ADObject -Identity $Paths.AdPath -Properties gPCMachineExtensionNames -Server $Domain.PDC -ErrorAction Stop
    $Ext = Merge-WdacExtensionNames ([string]$AdObj.gPCMachineExtensionNames) $Cse
    Set-ADObject -Identity $Paths.AdPath -Replace @{ gPCMachineExtensionNames = $Ext } -Server $Domain.PDC -ErrorAction Stop
    # Endpoints reprocess the GPO only when its version rises: AD versionNumber and GPT.INI are raised together
    $NewVer = Step-WdacGpoVersion $Paths $Domain
    Add-WdacResult $R 'OK' "$Mode SYSVOL" "$Payload <- $(@(Get-ChildItem -LiteralPath $Payload -File).Name -join ', ')"
    Add-WdacResult $R 'OK' "$Mode startup script" "powershell.exe $PsArgs"
    Add-WdacResult $R 'OK' "$Mode scheduled task" "$TaskName - SYSTEM, at creation (+1 min) and every $($Cfg.TaskIntervalHours) h, removed when no longer applied"
    Add-WdacResult $R 'OK' "$Mode GPO version" "computer version $NewVer; CSEs $Ext"

    # ------------------------------------------------------------ link to the OU, disabled (3_GPO_set_mode.ps1 enables one)
    $Link = (Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks | Where-Object { $_.DisplayName -eq $Name }
    if (-not $Link) { New-GPLink -Name $Name -Target $OU -LinkEnabled No -Server $Domain.PDC -ErrorAction Stop | Out-Null; Add-WdacResult $R 'OK' "$Mode link" "linked to $OU (DISABLED)" }
    else { Add-WdacResult $R 'OK' "$Mode link" "already linked to $OU (enabled=$($Link.Enabled)) - left as is" }
    # Version order row (a WARN was already added above when the order is off)
    if ($OtherPub -and -not $Order) { Add-WdacResult $R 'OK' 'Version order' $(if ($Mode -eq 'Enforce') { "Audit v$($OtherPub.Version) < Enforce v$Version" } else { "Audit v$Version < Enforce v$($OtherPub.Version)" }) }
    elseif (-not $OtherPub) { Add-WdacResult $R 'OK' 'Version order' "no $Other package is published yet" }
    # Inventory of both WDAC GPOs as they are now (a mode never published is listed without an ID)
    $Inventory = foreach ($M in 'Audit', 'Enforce') {
        $N = if ($M -eq 'Audit') { $Cfg.AuditGpoName } else { $Cfg.EnforceGpoName }
        $G = Get-GPO -Name $N -Server $Domain.PDC -ErrorAction SilentlyContinue
        $Pk = Get-WdacPublishedPackage $Cfg $Domain $M
        [pscustomobject]@{ Mode = $M; Name = $N; Id = $(if ($G) { "{$($G.Id)}" } else { '' }); Sysvol = $(if ($G) { (Get-WdacGpoPaths $G.Id $Domain).SysvolDomain } else { '' }); Version = $(if ($Pk) { "$($Pk.Version)" } else { '' }); Package = $(if ($M -eq $Mode) { $PackagePath } else { '' }) }
    }
    $Inventory | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Cfg.LogDir 'GPO-Inventory.json') -Encoding UTF8
    $Failed = 0
    Write-Host "Next: .\4_GPO_validate_gpos.ps1 -Mode $Mode, then $(if ($LinkNow -and $LinkNow.Enabled) { "the OU already runs $Mode - devices pick v$Version up on their own" } else { ".\3_GPO_set_mode.ps1 -Mode $Mode" })" -ForegroundColor Cyan
}
catch { Add-WdacResult $R 'FAIL' 'Create / update' $_.Exception.Message }
finally {
    # Exit 1 when the script stopped ($Failed still 1) or any row is FAIL; the table, CSV and transcript are always written
    $Failed = [math]::Max($Failed, (Write-WdacResults $R $Cfg 'GPO create / update'))
    Stop-WdacTranscript
}
if ($Failed) { exit 1 }
