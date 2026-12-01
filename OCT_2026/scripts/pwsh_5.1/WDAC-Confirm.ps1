<#
.SYNOPSIS
    Yellow Y/N confirmation gate for scripts that change App Control for Business (WDAC) on a device or in the domain.

.DESCRIPTION
    Library dot-sourced by the App Control scripts right before they change anything (a policy deployment, a GPO, a
    policy file). It has no param() block, changes nothing when loaded and defines two functions:
      Test-WdacInteractive - $true when a person can answer Read-Host in this session
      Confirm-WdacChange   - shows the change in yellow and asks 'Continue? [Y/N]'; returns to go on, throws 'STOP: ...'
                             to stop before the change

    How Confirm-WdacChange behaves:
      Interactive session:      the change is shown in yellow, then 'Continue? [Y/N]'. Y (or Yes) continues; N (or No) stops with
                                nothing changed. Any other answer is asked again (3 tries, then stop).
      -NoConfirm:               no prompt (MECM, scheduled tasks, GPO startup scripts); the change is still shown and transcribed.
      Non-interactive session:  without -NoConfirm the script stops before changing anything - it never waits for an answer.

    A stop is a terminating error whose message starts with 'STOP:', so the calling script ends (or records it in its own
    catch block) before the change is made.

    The file is shared by more than one script set: an identical copy sits in each scripts folder that uses it, because
    each folder is copied and used on its own. Change one copy, then copy it over the others.

.EXAMPLE
    . "$PSScriptRoot\WDAC-Confirm.ps1"
    Loads Test-WdacInteractive and Confirm-WdacChange into the calling script.

.EXAMPLE
    Confirm-WdacChange -NoConfirm:$NoConfirm -Action "ENFORCE PAW-WDAC-Enforced v2026.12.1.1 on $env:COMPUTERNAME" -Detail @('Scope: this device only', 'Undo: deploy a higher Audit version')
    Shows the change and the two detail lines in yellow, then asks 'Continue? [Y/N]'. With -NoConfirm it continues
    without asking; in a non-interactive session without -NoConfirm it throws 'STOP: ...' and nothing is changed.

.EXAMPLE
    if (-not (Test-WdacInteractive)) { Write-Warning 'No console: pass -NoConfirm for automation.' }
    Test-WdacInteractive is $false in a non-interactive session, in a process started with -NonInteractive, or when
    input is redirected.

.NOTES
    File:      WDAC-Confirm.ps1
    Role:      library, dot-sourced by the App Control scripts that change a device or the domain (directly, or through
               WDAC-GPO-Common.ps1)
    Authors:   dcodev1702
    Created:   2026-10-24
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7. No modules.
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (identical copies in OCT_2026/GPO/scripts, OCT_2026/scripts, OCT_2026/scripts/pwsh_5.1)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/README.md

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md
#>


# True when a person can answer Read-Host: an interactive desktop session, not started with -NonInteractive, stdin not redirected
function Test-WdacInteractive {
    if (-not [Environment]::UserInteractive) { return $false }
    # -NonInteractive (or an abbreviation of it, such as -noni) on this process's command line
    if (@([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '^-noni' }).Count -gt 0) { return $false }
    # Redirected or piped input would answer Read-Host instead of a person; a host that cannot tell is treated as interactive
    try { if ([Console]::IsInputRedirected) { return $false } } catch { }
    return $true
}

# Shows what is about to change in yellow and asks 'Continue? [Y/N]'. Returns when confirmed (or with -NoConfirm); throws
# 'STOP: ...' on N, after 3 invalid answers, or in a non-interactive session without -NoConfirm.
function Confirm-WdacChange {
    param(
        # What is about to change, e.g. 'ENFORCE PAW-WDAC-Enforced v2026.10.24.1 on PAW01'
        [Parameter(Mandatory)][string]$Action,
        # Extra lines: scope, effect, how to undo
        [string[]]$Detail = @(),
        # Automation (MECM, scheduled task, GPO startup script): show the change, do not ask
        [switch]$NoConfirm
    )
    Write-Host ''
    Write-Host "WARNING: this changes App Control - $Action" -ForegroundColor Yellow
    foreach ($Line in $Detail) { if ($Line) { Write-Host "  $Line" -ForegroundColor Yellow } }
    if ($NoConfirm) { Write-Host '  -NoConfirm: continuing without a prompt.' -ForegroundColor Yellow; return }
    # Fail closed: never wait for an answer nobody can give
    if (-not (Test-WdacInteractive)) {
        throw 'STOP: this change needs a Y/N confirmation, but the session is non-interactive. Nothing was changed. Run the script in an interactive console, or add -NoConfirm for automation.'
    }
    # Y / Yes continues and N / No stops (case-insensitive); any other answer is asked again, at most 3 times.
    # "$(...)" turns a $null answer into '' before Trim().
    for ($Try = 1; $Try -le 3; $Try++) {
        $Answer = "$(Read-Host 'Continue? [Y/N]')".Trim()
        if ($Answer -match '^(y|yes)$') { Write-Host '  Confirmed.' -ForegroundColor Yellow; return }
        if ($Answer -match '^(n|no)$') { break }
        Write-Host '  Please answer Y or N.' -ForegroundColor Yellow
    }
    throw 'STOP: not confirmed - nothing was changed.'
}
