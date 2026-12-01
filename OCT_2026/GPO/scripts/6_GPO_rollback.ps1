<#
.SYNOPSIS
    Step 6: rollback and removal - disables both WDAC GPO links, removes the policy from devices with CiTool, or
    deletes both GPOs.

.DESCRIPTION
    One action per run (-Action):
      DisableLinks  Disables both WDAC GPO links on the target OU (mode None). Devices KEEP their current policy
                    (a GPO never removes a .cip); the GPP deploy tasks are removed at their next refresh.
                    3_GPO_set_mode.ps1 enables a link again.
      RemovePolicy  CiTool --remove-policy for the policy GUID on each -ComputerName (default: this computer, in-process;
                    other names over WinRM). Takes effect immediately; a reboot completes the removal. The GUID is the
                    base policy in a WDAC GPO's manifest.json, else <WdacRoot>\Source\PolicyGuid.txt.
                    Refuses while a WDAC GPO link is enabled (the GPO would redeploy the policy) unless -Force.
      RemoveGpos    Unlinks and deletes both GPOs and their SYSVOL content. Devices keep their policy; run
                    RemovePolicy as well to clear them.

    Every action shows a yellow warning and asks Continue? [Y/N] once (three tries; N stops with nothing changed).
    -NoConfirm skips the prompt for automation; a non-interactive session without it stops before any change.
    -WhatIf (SupportsShouldProcess) skips the prompt and only reports what each action would do.

    To go back to AUDIT on enforced devices without removing anything, publish a new Audit package instead:
    3_GPO_set_mode.ps1 -Mode Audit, then 1_GPO_build_packages.ps1 -Mode Audit and 2_GPO_create_gpos.ps1 -Mode Audit
    (a version above the enforced one; README section 11.2). To move the OU to another policy GUID, run
    DisableLinks, RemovePolicy on every device of the OU, then RemoveGpos (README section 11.4).

.PARAMETER Action
    DisableLinks, RemovePolicy or RemoveGpos (required). See the description.

.PARAMETER ComputerName
    RemovePolicy only: the computers to remove the policy from. Default: this computer, handled in-process; other
    names are reached over WinRM.

.PARAMETER TargetOU
    Distinguished name of the target OU. Default: TargetOU in GPO-Settings.psd1, else the OU of this computer.
    Quote it when an OU name contains a space.

.PARAMETER AuditGpoName
    Name of the Audit GPO. Default: AuditGpoName in GPO-Settings.psd1, else '<OU name> - AppControl Audit'.

.PARAMETER EnforceGpoName
    Name of the Enforce GPO. Default: EnforceGpoName in GPO-Settings.psd1, else '<OU name> - AppControl Enforce'.

.PARAMETER Force
    RemovePolicy only: remove the policy even while a WDAC GPO link is enabled (for deliberate tests; the GPO
    deploys the policy again at its next run).

.PARAMETER NoConfirm
    Skip the Y/N confirmation (automation). Default: ask.

.EXAMPLE
    .\6_GPO_rollback.ps1 -Action DisableLinks -WhatIf
    Shows which links would be disabled; nothing changes and nothing is asked.

.EXAMPLE
    .\6_GPO_rollback.ps1 -Action DisableLinks
    Disables both WDAC GPO links on the target OU after Y; devices keep their policy.

.EXAMPLE
    .\6_GPO_rollback.ps1 -Action RemovePolicy -ComputerName PAW01, PAW02
    Removes the policy GUID from two devices over WinRM with CiTool (refused while a WDAC link is enabled).

.EXAMPLE
    .\6_GPO_rollback.ps1 -Action RemoveGpos -NoConfirm
    Unlinks and deletes both WDAC GPOs without the prompt (automation).

.OUTPUTS
    Result table on the console; transcript and PASS / WARN / FAIL CSV in <GpoRoot>\Logs (6_GPO_rollback-<stamp>.log
    / .csv). Exit 1 when the action FAILED.

.NOTES
    File:      6_GPO_rollback.ps1
    Step:      6 of the GPO flow (rollback and removal)
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-10-23
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7, elevated, RSAT GroupPolicy and ActiveDirectory modules, rights
               to link and delete the GPOs (Domain Admins, or Group Policy Creator Owners + Link GPOs on the OU);
               RemovePolicy: CiTool.exe on the devices, WinRM for every computer other than this one
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/GPO/scripts)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][ValidateSet('DisableLinks', 'RemovePolicy', 'RemoveGpos')][string]$Action,
    [string[]]$ComputerName = @($env:COMPUTERNAME),
    [string[]]$TargetOU,
    [string]$AuditGpoName,
    [string]$EnforceGpoName,
    [switch]$Force,
    # Skip the Y/N confirmation (automation); default: ask
    [switch]$NoConfirm
)

# Shared helpers; Initialize-WdacGpo checks elevation, reads GPO-Settings.psd1 (+ parameter overrides), starts the transcript
. "$PSScriptRoot\WDAC-GPO-Common.ps1"
$Cfg = Initialize-WdacGpo -ScriptName '6_GPO_rollback' -Overrides @{ TargetOU = $TargetOU; AuditGpoName = $AuditGpoName; EnforceGpoName = $EnforceGpoName }
$R = New-WdacResults
try {
    Import-WdacModule GroupPolicy; Import-WdacModule ActiveDirectory
    $Domain = Get-WdacDomainInfo
    $OU = Resolve-WdacTargetOU $Cfg $Domain
    # Both WDAC GPOs and their links on the target OU, read on the PDC emulator
    $Names = @($Cfg.AuditGpoName, $Cfg.EnforceGpoName)
    $Links = @((Get-GPInheritance -Target $OU -Server $Domain.PDC).GpoLinks | Where-Object { $_.DisplayName -in $Names })
    # Policy GUID: the base policy of the first WDAC GPO (Audit, then Enforce) that publishes a manifest, else the kit's PolicyGuid.txt
    $Guid = $null
    foreach ($N in $Names) {
        $G = Get-GPO -Name $N -Server $Domain.PDC -ErrorAction SilentlyContinue
        if ($G -and -not $Guid) { $P = Get-WdacGpoPaths $G.Id $Domain; $M = Read-WdacManifest (Join-Path $P.SysvolPdc $P.PayloadRel); if ($M) { $Guid = ($M.Policies | Where-Object { $_.Type -eq 'Base' } | Select-Object -First 1).PolicyGuid } }
    }
    if (-not $Guid) { $GuidFile = Join-Path $Cfg.WdacRoot 'Source\PolicyGuid.txt'; if (Test-Path $GuidFile) { $Guid = (Get-Content $GuidFile -Raw).Trim() } }
    # RemovePolicy gate (before the prompt): a known GUID, and no enabled link that would deploy the policy again
    if ($Action -eq 'RemovePolicy') {
        if (-not $Guid) { throw 'STOP: could not determine the policy GUID (no GPO manifest and no PolicyGuid.txt).' }
        $Enabled = @($Links | Where-Object { $_.Enabled })
        if ($Enabled -and -not $Force) { throw "STOP: $($Enabled.DisplayName -join ', ') is still ENABLED on $OU - the GPO would redeploy the policy. Run -Action DisableLinks first (or pass -Force for a deliberate test)." }
    }

    # One yellow Y/N for the whole action, then ShouldProcess only honours -WhatIf (which changes nothing and needs no answer)
    if (-not $WhatIfPreference) {
        $What = switch ($Action) {
            'DisableLinks' { @("disable both WDAC GPO links on $OU", 'Devices KEEP their current policy; nothing is removed. 3_GPO_set_mode.ps1 enables a link again.') }
            'RemovePolicy' { @("remove policy $Guid from $($ComputerName -join ', ')", 'CiTool --remove-policy takes effect immediately: that policy stops controlling what runs on those devices (a reboot completes the removal).') }
            'RemoveGpos' { @("unlink and DELETE '$($Names -join "' and '")'", 'Both GPOs and their SYSVOL content are deleted. Devices keep their policy; -Action RemovePolicy clears them.') }
        }
        Confirm-WdacChange -NoConfirm:$NoConfirm -Action $What[0] -Detail @($What[1])
        # ConfirmImpact High would make every ShouldProcess call prompt again; the Y/N above already decided
        $ConfirmPreference = 'None'
    }

    switch ($Action) {
        'DisableLinks' {
            # Disable, do not unlink: 3_GPO_set_mode.ps1 can enable the link again
            foreach ($L in $Links) {
                if ($PSCmdlet.ShouldProcess("$($L.DisplayName) on $OU", 'Disable GPO link')) { Set-GPLink -Name $L.DisplayName -Target $OU -LinkEnabled No -Server $Domain.PDC -ErrorAction Stop | Out-Null; Add-WdacResult $R 'OK' 'Link disabled' $L.DisplayName }
            }
            Add-WdacResult $R 'OK' 'Note' 'Devices keep their current App Control policy. Use -Action RemovePolicy to remove it.'
        }
        'RemovePolicy' {
            foreach ($Computer in $ComputerName) {
                if (-not $PSCmdlet.ShouldProcess("$Computer", "CiTool --remove-policy $Guid")) { continue }
                # Runs on the device (self-contained for WinRM): the policy before, the removal, the policy after, the STIG status
                $Remove = {
                    param($Guid)
                    $CiTool = Join-Path $env:SystemRoot 'System32\CiTool.exe'
                    $Before = @((& $CiTool --list-policies -json | ConvertFrom-Json).Policies) | Where-Object { $_.PolicyID -eq $Guid.Trim('{}').ToLower() } | Select-Object -First 1
                    $Out = & $CiTool --remove-policy $Guid -json
                    $Code = $LASTEXITCODE
                    $After = @((& $CiTool --list-policies -json | ConvertFrom-Json).Policies) | Where-Object { $_.PolicyID -eq $Guid.Trim('{}').ToLower() } | Select-Object -First 1
                    $DG = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
                    [pscustomobject]@{ Before = $(if ($Before) { "$($Before.FriendlyName) v$($Before.VersionString) active=$($Before.IsEnforced)" } else { 'not present' }); Output = ($Out -join ' '); Exit = $Code
                        After = $(if ($After) { "$($After.FriendlyName) v$($After.VersionString) active=$($After.IsEnforced)" } else { 'not present' }); KMCI = [int]$DG.CodeIntegrityPolicyEnforcementStatus; UMCI = [int]$DG.UsermodeCodeIntegrityPolicyEnforcementStatus }
                }
                # This computer in-process, other names over WinRM; a WinRM failure ends the run with a FAIL row
                $X = if (Test-WdacLocalComputer $Computer) { & $Remove $Guid } else { Invoke-Command -ComputerName $Computer -ScriptBlock $Remove -ArgumentList $Guid -ErrorAction Stop }
                Add-WdacResult $R $(if ($X.Exit -eq 0) { 'OK' } else { 'FAIL' }) "$Computer remove $Guid" "before: $($X.Before) | CiTool: $($X.Output) | after: $($X.After) | STIG now $(Format-WdacStig $X.KMCI $X.UMCI) (a reboot completes the removal)"
            }
        }
        'RemoveGpos' {
            foreach ($N in $Names) {
                $G = Get-GPO -Name $N -Server $Domain.PDC -ErrorAction SilentlyContinue
                if (-not $G) { continue }
                # Remove the link first (when there is one), then the GPO with its SYSVOL folder
                if ($PSCmdlet.ShouldProcess($N, 'Unlink and DELETE GPO')) {
                    if ($Links | Where-Object { $_.DisplayName -eq $N }) { Remove-GPLink -Name $N -Target $OU -Server $Domain.PDC -ErrorAction Stop | Out-Null }
                    Remove-GPO -Name $N -Server $Domain.PDC -ErrorAction Stop
                    Add-WdacResult $R 'OK' 'GPO deleted' $N
                }
            }
            Add-WdacResult $R 'OK' 'Note' 'Devices keep their current policy; the GPP tasks are removed at the next refresh. Use -Action RemovePolicy to clear devices.'
        }
    }
}
# A STOP (including a declined Y/N) or any other error becomes one FAIL row named after the action
catch { Add-WdacResult $R 'FAIL' $Action $_.Exception.Message }
# Always: result table + CSV and the end of the transcript; exit 1 when the action FAILED
finally {
    $Failed = Write-WdacResults $R $Cfg "Rollback ($Action)"
    Stop-WdacTranscript
}
if ($Failed) { exit 1 }
