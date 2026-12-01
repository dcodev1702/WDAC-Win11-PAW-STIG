<#
.SYNOPSIS
    Date-based App Control for Business (WDAC) policy versions, YYYY.MM.DD.N, never lower than any version already known
    for the policy.

.DESCRIPTION
    Library dot-sourced by the App Control scripts that compile or package a policy. It has no param() block and changes
    nothing: it reads policy XML, CiTool, archived .cip names and manifest.json files, and computes the next version.

      Scheme:  YYYY.MM.DD.N   (local date; the counter N starts at 1 every day)
               e.g. 2026.10.23.1, 2026.10.23.2 ... then 2026.10.24.1
      Windows compares the four parts in order, so the date always outranks the counter.
      Rule:    a new version is NEVER lower than the highest version already known for the policy (another reference device,
               clock skew, a build "in the future"): CiTool and the GPO endpoint script only ever move a policy forward.
      Note:    each part is a number, so CiTool / Event 3099 show 9 October as 2026.10.9.1 (no leading zeros).

    Functions (Name - purpose):
      Get-WdacVersionsFromXml         - VersionEx of policy XML file(s)
      Get-WdacActivePolicyVersion     - version(s) of a policy GUID as CiTool lists it on this computer
      Get-WdacVersionsFromArchive     - versions in archived binaries named <name>_v<a.b.c.d>.cip
      Get-WdacVersionsFromManifests   - versions of a policy GUID in manifest.json files under given folders
      Get-WdacVersionsFromGpoPackages - versions of a policy GUID in the GPO packages built on this device
      Get-WdacNextVersion             - the next version(s) above every known one, with the reason (Basis)

    The Get-WdacVersionsFrom* and Get-WdacActivePolicyVersion functions write [version] objects to the pipeline and
    skip what they cannot read, so they may return nothing: collect them with @(...) and pass the union to
    Get-WdacNextVersion -Known. Get-WdacNextVersion throws 'STOP: ...' when the daily counter would pass 65535.

    The file is shared by more than one script set: an identical copy sits in each scripts folder that uses it, because
    each folder is copied and used on its own. Change one copy, then copy it over the others.

.EXAMPLE
    . "$PSScriptRoot\WDAC-Version.ps1"
    Loads the version helpers into the calling script.

.EXAMPLE
    $Known = @(Get-WdacActivePolicyVersion $PolicyGuid) + @(Get-WdacVersionsFromXml $BaseXml) + @(Get-WdacVersionsFromGpoPackages $PolicyGuid)
    $Next  = Get-WdacNextVersion -Known $Known
    "$($Next.Versions[0]) ($($Next.Basis))"
    The next version for a policy: today's date and counter, above this device's active policy, the source XML and the
    GPO packages built on this device.

.EXAMPLE
    (Get-WdacNextVersion -Known ([version]'2026.12.1.3') -Count 2 -Date ([datetime]'2026-12-01')).Versions
    Returns 2026.12.1.4 and 2026.12.1.5: the highest known version is from the same day, so the counter continues after it.

.NOTES
    File:      WDAC-Version.ps1
    Role:      library, dot-sourced by the App Control scripts that compile or package a policy (directly, or through
               WDAC-GPO-Common.ps1)
    Authors:   dcodev1702
    Created:   2026-10-23
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7. No modules. Get-WdacActivePolicyVersion needs CiTool.exe
               (Windows 11 22H2 or later) and returns nothing without it.
    Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (identical copies in OCT_2026/GPO/scripts, OCT_2026/scripts, OCT_2026/scripts/pwsh_5.1)

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/README.md

.LINK
    https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md
#>


# Version(s) stamped in policy XML file(s): VersionEx of each file that exists, as [version]; unreadable files are skipped
function Get-WdacVersionsFromXml([string[]]$Path) {
    foreach ($P in $Path) {
        if (-not $P -or -not (Test-Path -LiteralPath $P)) { continue }
        $Doc = New-Object System.Xml.XmlDocument
        try { $Doc.Load($P); [version]$Doc.SiPolicy.VersionEx } catch { }
    }
}

# Version of the policy GUID as CiTool reports it on this computer (active or on disk). Nothing when CiTool.exe is missing
# or no GUID is given.
function Get-WdacActivePolicyVersion([string]$PolicyGuid) {
    $CiTool = Join-Path $env:SystemRoot 'System32\CiTool.exe'
    if (-not $PolicyGuid -or -not (Test-Path -LiteralPath $CiTool)) { return }
    # CiTool lists PolicyID without braces: compare the bare GUID
    $Guid = $PolicyGuid.Trim('{}').ToLower()
    foreach ($P in @((& $CiTool --list-policies -json | ConvertFrom-Json).Policies | Where-Object { $_.PolicyID -eq $Guid })) { try { [version]$P.VersionString } catch { } }
}

# Versions in archived binaries named <name>_v<a.b.c.d>.cip (C:\WDAC\Compiled). Pass -Name to count only one policy's archives
# (other policies, such as local supplementals, are archived in the same folder).
function Get-WdacVersionsFromArchive([string]$Folder = 'C:\WDAC\Compiled', [string[]]$Name = @('*')) {
    foreach ($F in @(Get-ChildItem -Path $Folder -Filter '*_v*.cip' -File -ErrorAction SilentlyContinue)) {
        # <name>_v<a.b.c.d>.cip: $Matches[1] = policy name, $Matches[2] = version; any other file name is skipped
        if ($F.Name -notmatch '^(.+)_v(\d+\.\d+\.\d+\.\d+)\.cip$') { continue }
        $Base = $Matches[1]; $Ver = $Matches[2]
        # -Name holds wildcard patterns (-like); the default '*' counts every archive
        if (@($Name | Where-Object { $Base -like $_ }).Count) { [version]$Ver }
    }
}

# Versions of the policy GUID in manifest.json files under the given folders (GPO packages and GPO SYSVOL payloads)
function Get-WdacVersionsFromManifests([string[]]$Folder, [string]$PolicyGuid) {
    foreach ($Root in $Folder) {
        if (-not $Root -or -not (Test-Path -LiteralPath $Root)) { continue }
        # GUIDs compared without braces and case-insensitively; a manifest that cannot be read or parsed is skipped
        foreach ($M in @(Get-ChildItem -Path $Root -Filter 'manifest.json' -Recurse -File -ErrorAction SilentlyContinue)) {
            try { foreach ($P in @((Get-Content -LiteralPath $M.FullName -Raw | ConvertFrom-Json).Policies | Where-Object { "$($_.PolicyGuid)".Trim('{}') -ieq $PolicyGuid.Trim('{}') })) { [version]$P.Version } } catch { }
        }
    }
}

# Versions of the policy GUID in the GPO packages built on THIS device (C:\WDAC\GPO\Packages\<stamp>\Audit|Enforce\manifest.json).
# The config scripts count them too: a version that a published Audit or Enforce package already uses must never be reused for
# a different policy, or an endpoint holding that package would treat the new policy as "already active".
function Get-WdacVersionsFromGpoPackages([string]$PolicyGuid, [string]$Root = 'C:\WDAC\GPO\Packages') {
    if ($PolicyGuid -and (Test-Path -LiteralPath $Root)) { Get-WdacVersionsFromManifests -Folder $Root -PolicyGuid $PolicyGuid }
}

# Returns $Count consecutive versions starting at today's date + counter, always above every known version, as an object:
# Versions (strings), Highest (the highest known version, or '(none)') and Basis (why this start). Throws STOP past 65535.
function Get-WdacNextVersion([version[]]$Known = @(), [int]$Count = 1, [datetime]$Date = (Get-Date)) {
    $Today = New-Object version $Date.Year, $Date.Month, $Date.Day, 1
    $Highest = @($Known | Where-Object { $_ } | Sort-Object) | Select-Object -Last 1
    $First = $Today
    $Basis = "today $($Date.ToString('yyyy-MM-dd')), counter 1"
    # Never downgrade: a known version from today or a later date (clock skew, another device) is continued, not undercut
    if ($Highest -and $Highest -ge $Today) {
        $First = New-Object version $Highest.Major, $Highest.Minor, $Highest.Build, ($Highest.Revision + 1)
        $SameDay = ($Highest.Major -eq $Today.Major -and $Highest.Minor -eq $Today.Minor -and $Highest.Build -eq $Today.Build)
        $Basis = if ($SameDay) { "today $($Date.ToString('yyyy-MM-dd')), next counter after v$Highest" } else { "v$Highest is later than today's date (clock skew or a future build) - continuing after it" }
    }
    # Each part of a policy version is a 16-bit number, so the counter cannot pass 65535
    if ($First.Revision + $Count - 1 -gt 65535) { throw "STOP: the daily counter would pass 65535 after v$Highest. Pass an explicit version." }
    [pscustomobject]@{
        Versions = @(for ($i = 0; $i -lt $Count; $i++) { "$($First.Major).$($First.Minor).$($First.Build).$($First.Revision + $i)" })
        Highest  = $(if ($Highest) { "$Highest" } else { '(none)' })
        Basis    = $Basis
    }
}
