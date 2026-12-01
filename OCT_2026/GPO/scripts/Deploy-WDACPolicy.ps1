<#
.SYNOPSIS
    Endpoint script of the WDAC GPOs: deploys the packaged App Control policy with CiTool.exe when the GPO carries
    a NEWER version than the one active on this computer, and raises the CodeIntegrity event log to CILogSizeMB.

.DESCRIPTION
    2_GPO_create_gpos.ps1 copies this script, manifest.json and the {PolicyGUID}.cip built by step 1 into each WDAC
    GPO (SYSVOL, Machine\Scripts\Startup\WDAC). SYSTEM runs it from the GPO startup script and from the GPP scheduled
    task WDAC-GPO-Deploy-<Mode> (about 1 minute after Group Policy creates the task, then every TaskIntervalHours),
    both as: powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <UNC>\Deploy-WDACPolicy.ps1
    -Mode <Mode> -NoConfirm. Windows PowerShell 5.1, ASCII-only, no ConfigCI.

    What one run does:
      - Takes the named mutex Global\WDAC-GPO-Deploy (waits up to 5 minutes), so the startup script and the task
        never deploy at the same time.
      - Skips servers and domain controllers (ProductType other than 1) and stops when CiTool.exe is missing
        (multiple-policy deployment needs Windows 11 22H2 or later).
      - Reads manifest.json. With -Mode, the manifest's Mode must be the same, otherwise nothing is deployed.
      - Warns when another custom base policy is active: it would intersect with this one (a file must pass both).
      - Raises the Microsoft-Windows-CodeIntegrity/Operational log to the manifest's CILogSizeMB (20 - 10240, else
        500 MB) with wevtutil, so a boot's worth of 3076 events survives until 5_1 reads them. It never lowers the
        log; a failure here is a warning and the policy step still runs.
      - For each policy in the manifest: checks the .cip's SHA-256 against the manifest, then compares its version
        with the active policy of the same GUID. Higher (or not active) -> CiTool --update-policy; equal -> no
        change; lower -> not deployed (it never downgrades). It never removes a policy.
      - Reads Win32_DeviceGuard and reports whether user-mode code integrity matches the mode (Audit 1, Enforce 2).

    A manual run shows each change in yellow and asks Continue? [Y/N] (three tries). It never waits without a
    console: there, without -NoConfirm, the log is not raised (2006) and the policy is not deployed (3006).

    Events (Application log, source WDAC-GPO):
      1000 version already active (no change)      2001 a newer version is active; not downgrading
      1001 policy deployed                          2002 another custom base policy is active (intersection)
      1002 UMCI matches the mode                    2003 skipped: not a Windows client edition
      1003 CodeIntegrity log raised                 2004 UMCI does not match the mode
                                                    2005 not deployed: not confirmed at the Y/N prompt
                                                    2006 CodeIntegrity log not raised, or an invalid CILogSizeMB
                                                    2010 another run is in progress
      3000 unexpected error, 3001 no CiTool.exe, 3002 mode mismatch, 3003 payload file missing, 3004 hash mismatch,
      3005 CiTool failed, 3006 not deployed: the session cannot answer the Y/N prompt and -NoConfirm was not passed

.PARAMETER Mode
    Audit or Enforce: the mode of the GPO that runs the script. When set, manifest.json must say the same Mode,
    otherwise nothing is deployed (event 3002). Default: empty (no check; the manifest's Mode is used).

.PARAMETER PayloadPath
    Folder that holds manifest.json and the .cip file(s). Default: the folder of this script, which is the GPO's
    SYSVOL payload folder when the GPO runs it.

.PARAMETER NoConfirm
    Deploy (and raise the log) without the Y/N prompt. The GPO startup script and scheduled task always pass it,
    because SYSTEM has no console. Default: ask.

.EXAMPLE
    powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \\example.mil\SysVol\example.mil\Policies\{GPO-GUID}\Machine\Scripts\Startup\WDAC\Deploy-WDACPolicy.ps1 -Mode Enforce -NoConfirm
    What the GPO startup script and the scheduled task run as SYSTEM.

.EXAMPLE
    .\Deploy-WDACPolicy.ps1 -Mode Audit
    Manual run from an elevated console in a copy of the Audit payload folder: asks Y/N before each change.

.EXAMPLE
    .\Deploy-WDACPolicy.ps1 -Mode Enforce -PayloadPath C:\WDAC\GPO\Packages\20261201-101500\Enforce -NoConfirm
    Deploys an Enforce package folder built by step 1 on a test device, without the prompt.

.OUTPUTS
    Log lines on stdout and in C:\Windows\Logs\WDAC-GPO\Deploy-WDACPolicy.log (moved to .log.old above 2 MB).
    C:\ProgramData\WDAC-GPO\state.json: last run, result, per-policy versions before / after, KMCI / UMCI, LastChange
    and CILog { WantMB, BeforeMB, AfterMB, Action }. The deployed .cip is kept in C:\ProgramData\WDAC-GPO.
    Exit 0 = deployed, no change, skipped or another run in progress; exit 1 = an error or a deployment not confirmed.

.NOTES
    File:      Deploy-WDACPolicy.ps1
    Step:      endpoint script run by the GPO (startup script + scheduled task WDAC-GPO-Deploy-<Mode>, as SYSTEM)
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-10-23
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 (powershell.exe), SYSTEM or elevated, Windows 11 22H2+ client edition
               (CiTool.exe), wevtutil.exe. No ConfigCI, no RSAT.
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/GPO/scripts)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md
#>
param(
    [ValidateSet('Audit', 'Enforce')][string]$Mode,
    [string]$PayloadPath = $PSScriptRoot,
    # Deploy without the Y/N prompt (GPO startup script, scheduled task, other automation); default: ask
    [switch]$NoConfirm
)

$ErrorActionPreference = 'Stop'
# Fixed endpoint locations: deploy log, state folder (state.json + the local .cip copy) and CiTool
$LogDir = Join-Path $env:SystemRoot 'Logs\WDAC-GPO'
$StateDir = Join-Path $env:ProgramData 'WDAC-GPO'
$LogFile = Join-Path $LogDir 'Deploy-WDACPolicy.log'
$CiTool = Join-Path $env:SystemRoot 'System32\CiTool.exe'
$Source = 'WDAC-GPO'
New-Item -Path $LogDir, $StateDir -ItemType Directory -Force | Out-Null
# Keep one generation: above 2 MB the log becomes .log.old and a new log starts
if ((Test-Path -LiteralPath $LogFile) -and (Get-Item -LiteralPath $LogFile).Length -gt 2MB) { Move-Item -LiteralPath $LogFile -Destination "$LogFile.old" -Force }
# Register the event source on the first run (best effort: the log file still records everything if this fails)
try { if (-not [System.Diagnostics.EventLog]::SourceExists($Source)) { New-EventLog -LogName Application -Source $Source } } catch { }

# One message to the log file, the Application event log (best effort) and stdout
function Write-Log([string]$Level, [int]$EventId, [string]$Message) {
    $Line = '{0} [{1}] [{2}] {3}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Mode, $Message
    Add-Content -LiteralPath $LogFile -Value $Line -Encoding UTF8
    $Type = switch ($Level) { 'ERROR' { 'Error' } 'WARN' { 'Warning' } default { 'Information' } }
    try { Write-EventLog -LogName Application -Source $Source -EventId $EventId -EntryType $Type -Message $Message } catch { }
    Write-Output $Line
}
# Win32_DeviceGuard values: 0 = OFF, 1 = AUDIT, 2 = ENFORCING (V-243450 kernel mode, V-243451 user mode; only 2 passes)
function Format-CiStatus([int]$Value) { "$Value ($(switch ($Value) { 0 { 'OFF' } 1 { 'AUDIT' } 2 { 'ENFORCING' } default { 'UNKNOWN' } }))" }
# Yellow warning + Y/N before a policy changes, unless -NoConfirm. Returns yes | no | noninteractive (never waits without a console).
# Same rules as WDAC-Confirm.ps1, repeated here because the GPO payload carries no helper scripts.
function Confirm-Deploy([string]$Text) {
    if ($NoConfirm) { return 'yes' }
    Write-Host "WARNING: this changes App Control on $($env:COMPUTERNAME) - $Text" -ForegroundColor Yellow
    # Interactive = a desktop session, not started with -NonInteractive, stdin not redirected
    $Interactive = [Environment]::UserInteractive -and @([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '^-noni' }).Count -eq 0
    try { if ([Console]::IsInputRedirected) { $Interactive = $false } } catch { }
    if (-not $Interactive) { return 'noninteractive' }
    for ($Try = 1; $Try -le 3; $Try++) {
        $Answer = "$(Read-Host 'Continue? [Y/N]')".Trim()
        if ($Answer -match '^(y|yes)$') { return 'yes' }
        if ($Answer -match '^(n|no)$') { return 'no' }
        Write-Host 'Please answer Y or N.' -ForegroundColor Yellow
    }
    return 'no'
}

# One run at a time on this computer (the startup script and the scheduled task can overlap): wait up to 5 minutes,
# then leave the deployment to the run that holds the mutex (event 2010, exit 0)
$Mutex = New-Object System.Threading.Mutex($false, 'Global\WDAC-GPO-Deploy')
if (-not $Mutex.WaitOne([TimeSpan]::FromMinutes(5))) { Write-Log 'WARN' 2010 'Another deployment run is still in progress; exiting.'; exit 0 }
$ExitCode = 0
# Record of this run for state.json (written in 'finally', also after an error); read by 5_GPO_validate_endpoint.ps1
$State = [ordered]@{ LastRun = (Get-Date).ToString('o'); Computer = $env:COMPUTERNAME; Mode = $Mode; Payload = $PayloadPath; Result = ''; Policies = @() }
try { do {
    # (do/while($false) lets the guards below 'break' out and still reach 'exit $ExitCode')
    $Run = "run as $([Security.Principal.WindowsIdentity]::GetCurrent().Name) from $PayloadPath"
    # Scope guard: Windows client editions only (servers and domain controllers never receive this policy)
    $OS = Get-CimInstance -ClassName Win32_OperatingSystem
    if ($OS.ProductType -ne 1) { Write-Log 'WARN' 2003 "Skipped: this deployment is for Windows client editions only (ProductType $($OS.ProductType), $($OS.Caption)). $Run"; $State.Result = 'Skipped (not a workstation)'; break }
    if (-not (Test-Path -LiteralPath $CiTool)) { Write-Log 'ERROR' 3001 "CiTool.exe not found - multiple-policy deployment needs Windows 11 22H2 or later. $Run"; $State.Result = 'Error (no CiTool)'; $ExitCode = 1; break }

    # manifest.json (written by step 1): mode, the .cip file(s) with GUID, version and SHA-256, CILogSizeMB
    $Manifest = Get-Content -LiteralPath (Join-Path $PayloadPath 'manifest.json') -Raw | ConvertFrom-Json
    if ($Mode -and $Manifest.Mode -ne $Mode) { Write-Log 'ERROR' 3002 "manifest.json says Mode '$($Manifest.Mode)' but this GPO runs the script with -Mode $Mode. Nothing deployed. $Run"; $State.Result = 'Error (mode mismatch)'; $ExitCode = 1; break }
    # Policies on this computer as CiTool reports them; @() keeps a single policy an array
    $Active = @((& $CiTool --list-policies -json | ConvertFrom-Json).Policies)
    $OurGuids = @($Manifest.Policies | ForEach-Object { $_.PolicyGuid.Trim('{}').ToLower() })

    # Another custom BASE policy would intersect with ours (a file must pass both)
    foreach ($Other in @($Active | Where-Object { -not $_.IsSystemPolicy -and $_.IsEnforced -and $_.PolicyID -eq $_.BasePolicyID -and $OurGuids -notcontains $_.PolicyID.ToLower() })) {
        Write-Log 'WARN' 2002 "Another custom base policy is active and will intersect with this one: $($Other.FriendlyName) {$($Other.PolicyID)} v$($Other.VersionString)."
    }

    # CodeIntegrity/Operational log: raised to the manifest's CILogSizeMB (20 - 10240, default 500) so a reboot's worth of 3076
    # audit events survives until 5_1_GPO_harvest_audit_events.ps1 reads them. Only ever raised, never lowered. A failure here is
    # a warning: the policy below is still deployed.
    $CiLog = 'Microsoft-Windows-CodeIntegrity/Operational'
    $WantMB = 500
    $Asked = "$($Manifest.CILogSizeMB)"
    # The manifest value is input: only a whole number from 20 to 10240 is used, anything else keeps 500 MB (event 2006)
    if ($Asked -match '^\d{1,5}$' -and [int]$Asked -ge 20 -and [int]$Asked -le 10240) { $WantMB = [int]$Asked }
    elseif ($Asked) { Write-Log 'WARN' 2006 "manifest.json CILogSizeMB '$Asked' is not a number from 20 to 10240 - using $WantMB MB." }
    $WantBytes = [int64]$WantMB * 1MB
    $LogBefore = [int64](Get-WinEvent -ListLog $CiLog -ErrorAction Stop).MaximumSizeInBytes
    $State.CILog = [ordered]@{ WantMB = $WantMB; BeforeMB = [math]::Round($LogBefore / 1MB, 1); AfterMB = [math]::Round($LogBefore / 1MB, 1); Action = 'NoChange' }
    # Only a log SMALLER than wanted is changed; success is proven by reading the size back, not by wevtutil's exit code alone
    if ($LogBefore -lt $WantBytes) {
        $Confirmed = Confirm-Deploy "raise the $CiLog event log from $($State.CILog.BeforeMB) MB to $WantMB MB (never lowered)"
        if ($Confirmed -eq 'yes') {
            $Wevtutil = Join-Path $env:SystemRoot 'System32\wevtutil.exe'
            # Native stderr must not become a terminating error under ErrorActionPreference Stop (Windows PowerShell 5.1)
            $Prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            try { $Out = & $Wevtutil 'sl' $CiLog "/ms:$WantBytes" 2>&1; $Code = $LASTEXITCODE } finally { $ErrorActionPreference = $Prev }
            $LogAfter = [int64](Get-WinEvent -ListLog $CiLog -ErrorAction Stop).MaximumSizeInBytes
            $State.CILog.AfterMB = [math]::Round($LogAfter / 1MB, 1)
            if ($Code -eq 0 -and $LogAfter -ge $WantBytes) { $State.CILog.Action = 'Raised'; Write-Log 'INFO' 1003 "$CiLog log raised from $($State.CILog.BeforeMB) MB to $($State.CILog.AfterMB) MB (CILogSizeMB $WantMB). $Run" }
            else { $State.CILog.Action = 'Error'; Write-Log 'WARN' 2006 "$CiLog log NOT raised: wevtutil exit $Code, size now $($State.CILog.AfterMB) MB, wanted $WantMB MB. $("$Out".Trim()) $Run" }
        }
        else {
            $State.CILog.Action = "Not raised ($Confirmed)"
            Write-Log 'WARN' 2006 "$CiLog log NOT raised to $WantMB MB (still $($State.CILog.BeforeMB) MB) - $(if ($Confirmed -eq 'noninteractive') { 'this session cannot answer the Y/N confirmation; the GPO startup script and task pass -NoConfirm' } else { 'not confirmed at the prompt' }). $Run"
        }
    }

    # Each policy in the manifest: verify the payload, compare versions, deploy only a higher version
    $Changed = 0
    foreach ($P in @($Manifest.Policies)) {
        $Guid = $P.PolicyGuid.Trim('{}').ToLower()
        $File = Join-Path $PayloadPath $P.File
        $Entry = [ordered]@{ PolicyGuid = $P.PolicyGuid; Type = $P.Type; Name = $P.Name; Wanted = $P.Version; Before = ''; After = ''; Action = '' }
        if (-not (Test-Path -LiteralPath $File)) { Write-Log 'ERROR' 3003 "Payload file missing: $File"; $Entry.Action = 'Error (file missing)'; $ExitCode = 1; $State.Policies += [pscustomobject]$Entry; continue }
        # The .cip must be the file step 1 built: an altered or half-replicated SYSVOL payload is never deployed
        $Hash = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash
        if ($Hash -ne $P.Sha256) { Write-Log 'ERROR' 3004 "Hash mismatch for $($P.File): payload $Hash, manifest $($P.Sha256). Not deployed."; $Entry.Action = 'Error (hash mismatch)'; $ExitCode = 1; $State.Policies += [pscustomobject]$Entry; continue }

        # Never downgrade: compare with the ACTIVE policy of this GUID as [version] (the four parts numerically, not as text)
        $Current = $Active | Where-Object { $_.PolicyID.ToLower() -eq $Guid -and $_.IsEnforced } | Select-Object -First 1
        if ($Current) { $Entry.Before = $Current.VersionString }
        if ($Current -and ([version]$Current.VersionString -gt [version]$P.Version)) {
            Write-Log 'WARN' 2001 "$($P.Name) {$Guid}: v$($Current.VersionString) is active, newer than the GPO's v$($P.Version) ($($Manifest.Mode)). Not downgrading - publish a higher version to change it."
            $Entry.Action = 'Skipped (newer active)'; $Entry.After = $Current.VersionString
        }
        elseif ($Current -and ([version]$Current.VersionString -eq [version]$P.Version)) {
            Write-Log 'INFO' 1000 "$($P.Name) {$Guid}: v$($P.Version) ($($Manifest.Mode)) is already active. $Run"
            $Entry.Action = 'Current'; $Entry.After = $Current.VersionString
        }
        # Higher version, or not active yet: confirm first (the assignment inside the condition keeps the answer for the log)
        elseif (($Confirmed = Confirm-Deploy "deploy $($P.Name) v$($P.Version) ($($Manifest.Mode)), active now: $(if ($Entry.Before) { "v$($Entry.Before)" } else { 'none' })") -ne 'yes') {
            if ($Confirmed -eq 'noninteractive') { Write-Log 'ERROR' 3006 "$($P.Name) {$Guid}: v$($P.Version) NOT deployed - this session cannot answer the Y/N confirmation. The GPO startup script and task pass -NoConfirm; add it to other automation. $Run" }
            else { Write-Log 'WARN' 2005 "$($P.Name) {$Guid}: v$($P.Version) NOT deployed - not confirmed at the prompt. $Run" }
            $Entry.Action = 'Not confirmed'; $Entry.After = $Entry.Before; $ExitCode = 1
        }
        else {
            # CiTool deploys a local copy of the .cip (kept in the state folder as the record of what was deployed)
            $Local = Join-Path $StateDir $P.File
            Copy-Item -LiteralPath $File -Destination $Local -Force
            $Out = & $CiTool --update-policy $Local -json
            # Success = exit code 0 AND, when the JSON parses, OperationResult 0
            $Op = try { ($Out -join "`n" | ConvertFrom-Json).OperationResult } catch { $null }
            if ($LASTEXITCODE -ne 0 -or ($null -ne $Op -and $Op -ne 0)) {
                Write-Log 'ERROR' 3005 "CiTool --update-policy failed for $($P.File) (exit $LASTEXITCODE, OperationResult $Op): $($Out -join ' ')"
                $Entry.Action = 'Error (CiTool)'; $ExitCode = 1
            }
            else {
                # Read CiTool again so the log shows the version that is really active now
                $Now = @((& $CiTool --list-policies -json | ConvertFrom-Json).Policies) | Where-Object { $_.PolicyID.ToLower() -eq $Guid } | Select-Object -First 1
                $Entry.After = $Now.VersionString; $Entry.Action = 'Deployed'; $Changed++
                Write-Log 'INFO' 1001 "$($P.Name) {$Guid}: deployed v$($P.Version) ($($Manifest.Mode)), was $(if ($Entry.Before) { "v$($Entry.Before)" } else { 'not active' }); CiTool now reports v$($Now.VersionString), IsAuthorized $($Now.IsAuthorized). SHA-256 $Hash. $Run"
            }
        }
        $State.Policies += [pscustomobject]$Entry
    }

    # STIG view after the run: user-mode code integrity must be 1 (AUDIT) for an Audit package, 2 (ENFORCING) for Enforce
    $DG = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
    $State.KMCI = [int]$DG.CodeIntegrityPolicyEnforcementStatus
    $State.UMCI = [int]$DG.UsermodeCodeIntegrityPolicyEnforcementStatus
    $Expected = if ($Manifest.Mode -eq 'Enforce') { 2 } else { 1 }
    $State.Result = if ($ExitCode) { 'Error' } elseif ($Changed) { 'Deployed' } else { 'NoChange' }
    if ($Changed) { $State.LastChange = (Get-Date).ToString('o') }
    $Level = if ($State.UMCI -eq $Expected) { 'INFO' } else { 'WARN' }
    Write-Log $Level $(if ($Level -eq 'INFO') { 1002 } else { 2004 }) "Win32_DeviceGuard V-243450 kernel = $(Format-CiStatus $State.KMCI), V-243451 user = $(Format-CiStatus $State.UMCI) (expected user $(Format-CiStatus $Expected) for $($Manifest.Mode))."
} while ($false) }
# Any terminating error (ErrorActionPreference Stop): event 3000, exit 1
catch {
    Write-Log 'ERROR' 3000 "Unexpected error: $($_.Exception.Message)"
    $State.Result = "Error: $($_.Exception.Message)"; $ExitCode = 1
}
# Always write state.json (keeping the LastChange of an earlier run when nothing changed now), then release the mutex
finally {
    $Previous = $null
    $StateFile = Join-Path $StateDir 'state.json'
    if (Test-Path -LiteralPath $StateFile) { try { $Previous = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json } catch { } }
    if (-not $State.LastChange -and $Previous -and $Previous.LastChange) { $State.LastChange = $Previous.LastChange }
    try { [pscustomobject]$State | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $StateFile -Encoding UTF8 } catch { }
    $Mutex.ReleaseMutex(); $Mutex.Dispose()
}
exit $ExitCode
