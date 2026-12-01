# Shared helpers for the WDAC GPO scripts (dot-sourced by 0_ to 6_). Works in Windows PowerShell 5.1 and PowerShell 7.

# Date-based policy versions (YYYY.MM.DD.N, never lower than any known version) - same file as in C:\WDAC\config\scripts
. "$PSScriptRoot\WDAC-Version.ps1"
# Yellow Y/N confirmation before App Control changes (-NoConfirm for automation) - same file as in C:\WDAC\config\scripts
. "$PSScriptRoot\WDAC-Confirm.ps1"

# Loads a Windows module in either edition (ConfigCI goes through the compatibility session in PowerShell 7)
function Import-WdacModule([string]$Name) {
    if (Get-Module -Name $Name) { return }
    if ($PSVersionTable.PSEdition -eq 'Core') {
        if ($Name -eq 'ConfigCI') { Import-Module ConfigCI -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction Stop 3>$null }
        else { Import-Module $Name -SkipEditionCheck -WarningAction SilentlyContinue -ErrorAction Stop 3>$null }
    }
    else { Import-Module $Name -WarningAction SilentlyContinue -ErrorAction Stop }
}

# Admin check, settings (GPO-Settings.psd1 + overrides), log folder and transcript
function Initialize-WdacGpo([string]$ScriptName, [hashtable]$Overrides = @{}, [switch]$NoTranscript) {
    $IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $IsAdmin) { throw 'STOP: run this script in an elevated PowerShell window ("Run as administrator").' }
    $Cfg = @{}
    $SettingsFile = Join-Path $PSScriptRoot 'GPO-Settings.psd1'
    if (Test-Path -LiteralPath $SettingsFile) { $Cfg = Import-PowerShellDataFile -LiteralPath $SettingsFile }
    # Where the target OU comes from, shown next to it in the output (Resolve-WdacTargetOU fills in the auto-detected case).
    # -TargetOU is [string[]] in every step: a DN typed without quotes (-TargetOU OU=PAWs,DC=corp,DC=mil) arrives split at its commas.
    $Cfg.TargetOUFrom = if ("$($Cfg.TargetOU)".Trim()) { 'TargetOU in GPO-Settings.psd1' } else { '' }
    if ($Overrides.TargetOU) { $Overrides.TargetOU = (@($Overrides.TargetOU) | ForEach-Object { "$_".Trim() }) -join ','; $Cfg.TargetOUFrom = '-TargetOU parameter' }
    # Where each GPO name comes from; an empty one is named after the target OU later (Resolve-WdacGpoNames)
    $Cfg.GpoNameFrom = @{}
    foreach ($Key in 'AuditGpoName', 'EnforceGpoName') {
        $Cfg.GpoNameFrom[$Key] = if ($Overrides[$Key]) { "-$Key parameter" } elseif ("$($Cfg[$Key])".Trim()) { 'GPO-Settings.psd1' } else { '' }
    }
    foreach ($Key in @($Overrides.Keys)) { if ($Overrides[$Key]) { $Cfg[$Key] = $Overrides[$Key] } }
    if ("$($Cfg.AuditGpoName)".Trim() -and "$($Cfg.AuditGpoName)".Trim() -eq "$($Cfg.EnforceGpoName)".Trim()) { throw "STOP: AuditGpoName and EnforceGpoName are both '$($Cfg.AuditGpoName)' - the Audit and Enforce GPOs need different names. Nothing was changed." }
    foreach ($Key in 'PolicyNamePrefix', 'WdacRoot', 'GpoRoot') { if (-not $Cfg[$Key]) { throw "STOP: setting '$Key' is empty (GPO-Settings.psd1)." } }
    if (-not $Cfg.TaskIntervalHours) { $Cfg.TaskIntervalHours = 4 }
    if (-not $Cfg.CILogSizeMB) { $Cfg.CILogSizeMB = 500 }
    $LogMB = 0
    if (-not [int]::TryParse("$($Cfg.CILogSizeMB)", [ref]$LogMB) -or $LogMB -lt 20 -or $LogMB -gt 10240) { throw "STOP: setting 'CILogSizeMB' is '$($Cfg.CILogSizeMB)' (GPO-Settings.psd1) - use a whole number of megabytes from 20 to 10240. Nothing was changed." }
    $Cfg.CILogSizeMB = $LogMB
    $Cfg.LogDir = Join-Path $Cfg.GpoRoot 'Logs'
    $Cfg.PackageRoot = Join-Path $Cfg.GpoRoot 'Packages'
    $Cfg.HarvestRoot = Join-Path $Cfg.GpoRoot 'Harvest'
    $Cfg.SourceDir = Join-Path $Cfg.WdacRoot 'Source'
    New-Item -Path $Cfg.LogDir, $Cfg.PackageRoot -ItemType Directory -Force | Out-Null
    $Cfg.Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $Cfg.ScriptName = $ScriptName
    if (-not $NoTranscript) {
        $Cfg.Transcript = Join-Path $Cfg.LogDir "$ScriptName-$($Cfg.Stamp).log"
        Start-Transcript -Path $Cfg.Transcript | Out-Null
    }
    return $Cfg
}

function Stop-WdacTranscript { try { Stop-Transcript | Out-Null } catch { } }

# Distinguished name of the OU (or container) that holds a computer account (default: this computer). It is read on the PDC
# emulator of this computer's domain - the domain controller the GPO links are written to - not on whichever domain controller
# of the signed-in user's domain answers first.
function Get-WdacComputerOU([string]$ComputerName = $env:COMPUTERNAME, $Domain) {
    if (-not $Domain) { $Domain = Get-WdacDomainInfo }
    try { $Dn = "$((Get-ADComputer -Identity $ComputerName -Server $Domain.PDC -ErrorAction Stop).DistinguishedName)" }
    catch { throw "STOP: computer '$ComputerName' was not found in domain $($Domain.DnsRoot) on $($Domain.PDC): $($_.Exception.Message)" }
    return ($Dn -replace '^CN=(?:\\,|[^,])+,', '')
}

# Target OU: -TargetOU, else TargetOU in GPO-Settings.psd1, else the OU that holds this computer's account; $Cfg.TargetOUFrom
# says which, for the output. An OU of another domain (for example a settings file copied from another enclave) or a container
# that cannot hold GPO links (CN=Computers) stops here, before anything is read from or written to the wrong place.
# Then fills in any empty GPO name from that OU (Resolve-WdacGpoNames).
function Resolve-WdacTargetOU($Cfg, $Domain) {
    $OU = "$($Cfg.TargetOU)".Trim()
    if (-not $OU) { $OU = Get-WdacComputerOU $env:COMPUTERNAME $Domain; $Cfg.TargetOUFrom = "auto-detected: OU of this computer $env:COMPUTERNAME" }
    $From = if ($Cfg.TargetOUFrom) { " (from $($Cfg.TargetOUFrom))" } else { '' }
    if ($Domain -and $Domain.DN) {
        $Norm = { param($Dn) ("$Dn" -replace '\s*,\s*', ',').ToLowerInvariant() }
        if (-not (& $Norm $OU).EndsWith(',' + (& $Norm $Domain.DN))) {
            throw "STOP: target OU '$OU'$From is not in domain $($Domain.DnsRoot) ($($Domain.DN)). Set TargetOU in GPO-Settings.psd1 (or pass -TargetOU in quotes) to an OU of this domain, or leave it empty to use the OU of this computer. Nothing was changed."
        }
    }
    if ($OU -notmatch '^(?i)OU=') {
        throw "STOP: target '$OU'$From is not an organizational unit - GPOs cannot be linked to a container such as CN=Computers. Move the computer accounts into an OU and set TargetOU to it (or move this computer there and leave TargetOU empty). Nothing was changed."
    }
    Resolve-WdacGpoNames $Cfg $OU
    return $OU
}

# GPO names: one set in GPO-Settings.psd1 or by -AuditGpoName / -EnforceGpoName wins; an empty one is named after the target OU,
# '<OU name> - AppControl Audit' / '<OU name> - AppControl Enforce'. $Cfg.GpoNameFrom says which, for the output.
function Resolve-WdacGpoNames($Cfg, [string]$OU) {
    if (-not $Cfg.GpoNameFrom) { $Cfg.GpoNameFrom = @{} }
    $OuName = [regex]::Match($OU, '^(?i)OU=((?:\\.|[^,])+)').Groups[1].Value -replace '\\(.)', '$1'
    foreach ($Mode in 'Audit', 'Enforce') {
        $Key = "${Mode}GpoName"
        if (-not "$($Cfg[$Key])".Trim()) { $Cfg[$Key] = "$OuName - AppControl $Mode"; $Cfg.GpoNameFrom[$Key] = "the name of OU '$OuName'" }
    }
    if ("$($Cfg.AuditGpoName)".Trim() -eq "$($Cfg.EnforceGpoName)".Trim()) { throw "STOP: AuditGpoName and EnforceGpoName are both '$($Cfg.AuditGpoName)' - the Audit and Enforce GPOs need different names. Nothing was changed." }
}

# The two GPO names with their source, for the output
function Format-WdacGpoNames($Cfg) {
    $F = if ($Cfg.GpoNameFrom) { $Cfg.GpoNameFrom } else { @{} }
    if ($F.AuditGpoName -eq $F.EnforceGpoName) { "'$($Cfg.AuditGpoName)' / '$($Cfg.EnforceGpoName)' (from $($F.AuditGpoName))" }
    else { "'$($Cfg.AuditGpoName)' (from $($F.AuditGpoName)) / '$($Cfg.EnforceGpoName)' (from $($F.EnforceGpoName))" }
}

# True when a -ComputerName value means THIS computer, which is then checked in-process, never over WinRM: its NetBIOS name
# ($env:COMPUTERNAME, at most 15 characters), its full DNS host name (which can be longer - a 16-character host name has a
# truncated NetBIOS name), its FQDN, localhost, '.', or the loopback address.
function Test-WdacLocalComputer([string]$Name) {
    $N = "$Name".Trim().TrimEnd('.')
    if (-not $N -or $N -eq '.') { return $true }
    $Cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $Mine = @($env:COMPUTERNAME, $Cs.Name, $Cs.DNSHostName, [Net.Dns]::GetHostName(), 'localhost', '127.0.0.1', '::1')
    if ($Cs.DNSHostName -and $Cs.Domain) { $Mine += "$($Cs.DNSHostName).$($Cs.Domain)" }
    return (@($Mine | Where-Object { $_ -and "$_" -ieq $N }).Count -gt 0)
}

# The domain of THIS computer (not of the signed-in account, which can belong to another domain of the forest)
function Get-WdacDomainInfo {
    Import-WdacModule ActiveDirectory
    $D = Get-ADDomain -Current LocalComputer -ErrorAction Stop
    [pscustomobject]@{ DnsRoot = $D.DNSRoot; DN = $D.DistinguishedName; PDC = $D.PDCEmulator; NetBIOS = $D.NetBIOSName }
}

# AD and SYSVOL locations of a GPO (writes go to the PDC emulator, endpoints read through the domain namespace)
function Get-WdacGpoPaths($GpoId, $Domain) {
    $Id = '{' + ("$GpoId".Trim('{}')).ToUpper() + '}'
    [pscustomobject]@{
        Id           = $Id
        AdPath       = "CN=$Id,CN=Policies,CN=System,$($Domain.DN)"
        SysvolPdc    = "\\$($Domain.PDC)\SYSVOL\$($Domain.DnsRoot)\Policies\$Id"
        SysvolDomain = "\\$($Domain.DnsRoot)\SysVol\$($Domain.DnsRoot)\Policies\$Id"
        PayloadRel   = 'Machine\Scripts\Startup\WDAC'
    }
}

# Merges client-side-extension entries ([{CSE}{Tool}...]) into gPCMachineExtensionNames, sorted the way GPMC writes them
function Merge-WdacExtensionNames([string]$Existing, [string[]]$Add) {
    $Map = @{}
    foreach ($Block in [regex]::Matches("$Existing$($Add -join '')", '\[([^\]]+)\]')) {
        $Guids = @([regex]::Matches($Block.Groups[1].Value, '\{[0-9A-Fa-f-]{36}\}') | ForEach-Object { $_.Value.ToUpper() })
        if ($Guids.Count -eq 0) { continue }
        if (-not $Map.ContainsKey($Guids[0])) { $Map[$Guids[0]] = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
        foreach ($Tool in @($Guids | Select-Object -Skip 1)) { [void]$Map[$Guids[0]].Add($Tool) }
    }
    return (@($Map.Keys | Sort-Object | ForEach-Object { '[' + $_ + (@($Map[$_]) -join '') + ']' }) -join '')
}

# Raises the computer-side version of a GPO by one in AD and GPT.INI so endpoints reprocess it
function Step-WdacGpoVersion($Paths, $Domain) {
    $Obj = Get-ADObject -Identity $Paths.AdPath -Properties versionNumber -Server $Domain.PDC -ErrorAction Stop
    $New = [int]$Obj.versionNumber + 1
    Set-ADObject -Identity $Paths.AdPath -Replace @{ versionNumber = $New } -Server $Domain.PDC -ErrorAction Stop
    $Ini = Join-Path $Paths.SysvolPdc 'GPT.INI'
    $Lines = if (Test-Path -LiteralPath $Ini) { @(Get-Content -LiteralPath $Ini) } else { @('[General]') }
    if ($Lines -match '^Version=') { $Lines = @($Lines | ForEach-Object { if ($_ -match '^Version=') { "Version=$New" } else { $_ } }) } else { $Lines += "Version=$New" }
    Set-Content -LiteralPath $Ini -Value $Lines -Encoding Ascii
    return $New
}

# SYSVOL payload folders of both WDAC GPOs (what endpoints can already see); nothing when the GPOs do not exist yet
function Get-WdacPublishedPayloads($Cfg) {
    try {
        Import-WdacModule GroupPolicy; Import-WdacModule ActiveDirectory
        $Domain = Get-WdacDomainInfo
        if (-not $Cfg.AuditGpoName -or -not $Cfg.EnforceGpoName) { [void](Resolve-WdacTargetOU $Cfg $Domain) }   # names an empty GPO name after the target OU
        foreach ($Name in $Cfg.AuditGpoName, $Cfg.EnforceGpoName) {
            $G = Get-GPO -Name $Name -Server $Domain.PDC -ErrorAction SilentlyContinue
            if ($G) { $P = Get-WdacGpoPaths $G.Id $Domain; Join-Path $P.SysvolPdc $P.PayloadRel }
        }
    }
    catch { }
}

# Next package version for a policy GUID: today's date + counter, above every version known from the source XML, this device's
# active policy, earlier packages in Packages\ and the packages already PUBLISHED in both GPOs. One version per build: Audit and
# Enforce are built separately (1_GPO_build_packages.ps1 -Mode), and each new one lands above everything before it.
function Get-WdacPackageVersions($Cfg, [string]$Guid, [string]$SourceXml, [int]$Count = 1) {
    $Published = @(Get-WdacPublishedPayloads $Cfg)
    $Known = @(Get-WdacVersionsFromXml $SourceXml) + @(Get-WdacActivePolicyVersion $Guid) + @(Get-WdacVersionsFromManifests (@($Cfg.PackageRoot) + $Published) $Guid)
    $Plan = Get-WdacNextVersion -Known $Known -Count $Count
    $Plan | Add-Member -NotePropertyName Sources -NotePropertyValue "source XML, this device's active policy, earlier packages, $($Published.Count) published GPO payload(s)"
    return $Plan
}

# Reads manifest.json from a package folder or a GPO payload folder
function Read-WdacManifest([string]$Folder) {
    $File = Join-Path $Folder 'manifest.json'
    if (-not (Test-Path -LiteralPath $File)) { return $null }
    return (Get-Content -LiteralPath $File -Raw | ConvertFrom-Json)
}

# The package folder step 1 built last for one mode: Packages\latest-<Mode>.txt -> Packages\<stamp> (its <Mode> subfolder holds the
# payload). $null when that mode was never built on this device.
function Get-WdacLatestPackage($Cfg, [ValidateSet('Audit', 'Enforce')][string]$Mode) {
    $Pointer = Join-Path $Cfg.PackageRoot "latest-$Mode.txt"
    if (-not (Test-Path -LiteralPath $Pointer)) { return $null }
    $Folder = (Get-Content -LiteralPath $Pointer -Raw).Trim()
    if (-not $Folder -or -not (Test-Path -LiteralPath (Join-Path $Folder $Mode))) { return $null }
    return $Folder
}

# What one WDAC GPO publishes, read from SYSVOL on the PDC emulator: GPO, payload folder, manifest, base policy version and GUID.
# $null when the GPO or its manifest does not exist. Needs the GroupPolicy module and $Cfg.AuditGpoName / EnforceGpoName resolved.
function Get-WdacPublishedPackage($Cfg, $Domain, [ValidateSet('Audit', 'Enforce')][string]$Mode) {
    $Name = if ($Mode -eq 'Audit') { $Cfg.AuditGpoName } else { $Cfg.EnforceGpoName }
    $G = Get-GPO -Name $Name -Server $Domain.PDC -ErrorAction SilentlyContinue
    if (-not $G) { return $null }
    $P = Get-WdacGpoPaths $G.Id $Domain
    $Payload = Join-Path $P.SysvolPdc $P.PayloadRel
    $M = Read-WdacManifest $Payload
    if (-not $M) { return $null }
    $Base = @($M.Policies | Where-Object { $_.Type -eq 'Base' }) | Select-Object -First 1
    [pscustomobject]@{ Mode = $Mode; Name = $Name; Gpo = $G; Paths = $P; Payload = $Payload; Manifest = $M; Version = [version]$Base.Version; Guid = "$($Base.PolicyGuid)"; Base = $Base }
}

# Both published packages, keyed by mode (only the ones that exist). Never throws: a domain that cannot be read gives an empty
# table and $Cfg.PublishedError says why, so read-only callers (step 1's version plan) still work off the domain.
function Get-WdacPublishedPackages($Cfg) {
    $Out = @{}
    try {
        Import-WdacModule GroupPolicy; Import-WdacModule ActiveDirectory
        $Domain = Get-WdacDomainInfo
        if (-not $Cfg.AuditGpoName -or -not $Cfg.EnforceGpoName) { [void](Resolve-WdacTargetOU $Cfg $Domain) }
        foreach ($Mode in 'Audit', 'Enforce') { $P = Get-WdacPublishedPackage $Cfg $Domain $Mode; if ($P) { $Out[$Mode] = $P } }
        $Cfg.PublishedError = ''
    }
    catch { $Cfg.PublishedError = $_.Exception.Message }
    return $Out
}

# The exact policy XML behind a package, when it is on this device and unchanged: the manifest's PolicyXml (the XML step 1 compiled),
# else its SourceXml. Returns @{ Path; Why } - Path is empty when neither file is here with the recorded SHA-256.
function Get-WdacPackageXml($Manifest) {
    foreach ($Pair in @(@('PolicyXml', 'PolicyXmlSha256'), @('SourceXml', 'SourceXmlSha256'))) {
        $Path = "$($Manifest.($Pair[0]))"; $Want = "$($Manifest.($Pair[1]))"
        if (-not $Path -or -not $Want) { continue }
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { continue }
        if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq $Want) { return @{ Path = $Path; Why = "$($Pair[0]) $Path (SHA-256 matches the manifest)" } }
    }
    return @{ Path = ''; Why = "neither the package XML ($($Manifest.PolicyXml)) nor its source ($($Manifest.SourceXml)) is on this device with the SHA-256 recorded in the manifest" }
}

# Option names of a policy (Rules/Rule/Option), sorted
function Get-WdacPolicyOptions([string]$XmlPath) {
    $D = New-Object System.Xml.XmlDocument; $D.Load($XmlPath)
    return , @(@($D.SiPolicy.Rules.Rule | ForEach-Object { "$($_.Option)" } | Where-Object { $_ }) | Sort-Object -Unique)
}

# Content signatures of every rule in a policy, WITHOUT rule IDs or friendly names: Merge-CIPolicy renames every ID (base rules
# included), so rules are compared by what they allow or deny and in which signing scenario. One string per file rule, signer and
# scenario membership. Used to prove that no rule was lost (a superset) or that two policies hold the same rules.
function Get-WdacRuleSignatures([string]$XmlPath) {
    $D = New-Object System.Xml.XmlDocument; $D.Load($XmlPath)
    $Ns = New-Object System.Xml.XmlNamespaceManager $D.NameTable; $Ns.AddNamespace('s', 'urn:schemas-microsoft-com:sipolicy')
    $Set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $Rule = @{}
    foreach ($R in @($D.SelectNodes('/s:SiPolicy/s:FileRules/*', $Ns))) {
        $Attrs = @(foreach ($A in $R.Attributes) { if ($A.Name -notin 'ID', 'FriendlyName' -and $A.Name -notlike 'xmlns*') { "$($A.Name)=$($A.Value)" } }) | Sort-Object
        $Rule[$R.GetAttribute('ID')] = "$($R.LocalName)[$($Attrs -join ';')]"
    }
    $Eku = @{}
    foreach ($E in @($D.SelectNodes('/s:SiPolicy/s:EKUs/s:EKU', $Ns))) { $Eku[$E.GetAttribute('ID')] = $E.GetAttribute('Value') }
    $Signer = @{}
    foreach ($S in @($D.SelectNodes('/s:SiPolicy/s:Signers/s:Signer', $Ns))) {
        $Parts = New-Object System.Collections.Generic.List[string]
        $Parts.Add("Name=$($S.GetAttribute('Name'))")
        foreach ($C in @($S.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })) {
            switch ($C.LocalName) {
                'CertEKU' { $Parts.Add("EKU=$($Eku[$C.GetAttribute('ID')])") }
                'FileAttribRef' { $Parts.Add("Attrib=$($Rule[$C.GetAttribute('RuleID')])") }
                default { $Parts.Add("$($C.LocalName)=$($C.GetAttribute('Type'))/$($C.GetAttribute('Value'))") }
            }
        }
        $Signer[$S.GetAttribute('ID')] = "Signer[$((@($Parts) | Sort-Object) -join ';')]"
    }
    foreach ($Id in $Rule.Keys) { [void]$Set.Add("Rule $($Rule[$Id])") }
    foreach ($Id in $Signer.Keys) { [void]$Set.Add("Signer $($Signer[$Id])") }
    foreach ($Sc in @($D.SelectNodes('/s:SiPolicy/s:SigningScenarios/s:SigningScenario', $Ns))) {
        $V = $Sc.GetAttribute('Value')
        foreach ($A in @($Sc.SelectNodes('s:ProductSigners/s:AllowedSigners/s:AllowedSigner', $Ns))) {
            $Except = @(foreach ($X in @($A.SelectNodes('s:ExceptDenyRule', $Ns))) { $Rule[$X.GetAttribute('DenyRuleID')] }) | Sort-Object
            [void]$Set.Add("Scenario $V allowed $($Signer[$A.GetAttribute('SignerId')]) except [$($Except -join ';')]")
        }
        foreach ($X in @($Sc.SelectNodes('s:ProductSigners/s:DeniedSigners/s:DeniedSigner', $Ns))) { [void]$Set.Add("Scenario $V denied $($Signer[$X.GetAttribute('SignerId')])") }
        foreach ($F in @($Sc.SelectNodes('s:ProductSigners/s:FileRulesRef/s:FileRuleRef', $Ns))) { [void]$Set.Add("Scenario $V rule $($Rule[$F.GetAttribute('RuleID')])") }
    }
    foreach ($C in @($D.SelectNodes('/s:SiPolicy/s:CiSigners/s:CiSigner', $Ns))) { [void]$Set.Add("CiSigner $($Signer[$C.GetAttribute('SignerId')])") }
    foreach ($U in @($D.SelectNodes('/s:SiPolicy/s:UpdatePolicySigners/s:UpdatePolicySigner', $Ns))) { [void]$Set.Add("UpdatePolicySigner $($Signer[$U.GetAttribute('SignerId')])") }
    return , $Set
}

# Rule signatures in $Reference that $Difference lacks (Get-WdacRuleSignatures). Empty = nothing of $Reference was lost.
function Get-WdacMissingRules([string]$Reference, [string]$Difference) {
    $Want = Get-WdacRuleSignatures $Reference; $Have = Get-WdacRuleSignatures $Difference
    return , @($Want | Where-Object { -not $Have.Contains($_) })
}

# The newest harvest record (5_1_GPO_harvest_audit_events.ps1): Harvest\latest.json, or $null
function Get-WdacLatestHarvest($Cfg) {
    $File = Join-Path $Cfg.HarvestRoot 'latest.json'
    if (-not (Test-Path -LiteralPath $File)) { return $null }
    try { return (Get-Content -LiteralPath $File -Raw | ConvertFrom-Json) } catch { return $null }
}

# Every harvest record on this device, newest first (Harvest\<stamp>\harvest.json). Writes the records to the pipeline one by one.
function Get-WdacHarvestRecords($Cfg) {
    if (-not (Test-Path -LiteralPath $Cfg.HarvestRoot)) { return }
    foreach ($Dir in @(Get-ChildItem -LiteralPath $Cfg.HarvestRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending)) {
        $F = Join-Path $Dir.FullName 'harvest.json'
        if (Test-Path -LiteralPath $F) { try { Get-Content -LiteralPath $F -Raw | ConvertFrom-Json } catch { } }
    }
}

# The kit's Base-Audit.xml is the same file in every enclave: compare a file with the kit's SHA256SUMS.txt next to it.
# Returns @{ Status = OK|WARN; Detail }.
function Test-WdacKitHash([string]$XmlPath) {
    $Sums = Join-Path (Split-Path -Parent $XmlPath) 'SHA256SUMS.txt'
    $Name = Split-Path -Leaf $XmlPath
    if (-not (Test-Path -LiteralPath $Sums)) { return @{ Status = 'WARN'; Detail = "no SHA256SUMS.txt next to $Name - copy the kit's SHA256SUMS.txt into $(Split-Path -Parent $XmlPath) to prove it is the kit's file" } }
    $Want = ''
    foreach ($Line in Get-Content -LiteralPath $Sums) { if ($Line -match '^([0-9A-Fa-f]{64})\s+(\S.*)$' -and $Matches[2].Trim() -ieq $Name) { $Want = $Matches[1].ToUpper() } }
    $Have = (Get-FileHash -LiteralPath $XmlPath -Algorithm SHA256).Hash
    if (-not $Want) { return @{ Status = 'WARN'; Detail = "$Name is not listed in SHA256SUMS.txt (SHA-256 $Have)" } }
    if ($Want -ne $Have) { return @{ Status = 'WARN'; Detail = "$Name differs from the kit: SHA-256 $Have, SHA256SUMS.txt says $Want - every enclave must start from the same Base-Audit.xml" } }
    return @{ Status = 'OK'; Detail = "$Name matches the kit (SHA-256 $Have)" }
}

# Portability gate for a policy XML that is published to other OUs and domains (enclaves). A FilePath rule under a named user
# profile (C:\Users\<name>\...) works for that one user only, carries the user name - and the domain, in a <user>.<DOMAIN> profile
# folder - into every enclave, and runtime FilePath rule protection ignores user-writable folders anyway: FAIL. The same text in
# any other attribute or value (a FriendlyName copied from an event, for example) only discloses the name: WARN.
function Get-WdacPortabilityFindings([string]$XmlPath) {
    $Rows = New-Object System.Collections.Generic.List[object]
    $Name = Split-Path -Leaf $XmlPath
    $Doc = New-Object System.Xml.XmlDocument
    try { $Doc.Load($XmlPath) }
    catch { $Rows.Add([pscustomobject]@{ Status = 'FAIL'; Check = "$Name portability"; Detail = "cannot read the XML: $($_.Exception.Message)" }); return , $Rows.ToArray() }
    $ProfileRx = '(?i)\\Users\\(?!(?:Public|Default|Default User|All Users)(?:\\|$))([^\\*]+)'
    $RuleIds = New-Object System.Collections.Generic.List[string]
    $Named = New-Object System.Collections.Generic.List[string]
    $TextHits = New-Object System.Collections.Generic.List[string]
    foreach ($Node in @($Doc.SelectNodes('//@*')) + @($Doc.SelectNodes('//text()'))) {
        $M = [regex]::Match("$($Node.Value)", $ProfileRx)
        if (-not $M.Success) { continue }
        $Named.Add($M.Groups[1].Value)
        $Owner = if ($Node.NodeType -eq 'Attribute') { $Node.OwnerElement } else { $Node.ParentNode }
        $Id = if ($Owner -and $Owner.GetAttribute('ID')) { $Owner.GetAttribute('ID') } else { $Owner.LocalName }
        if ($Node.NodeType -eq 'Attribute' -and $Node.LocalName -eq 'FilePath') { if (-not $RuleIds.Contains($Id)) { $RuleIds.Add($Id) } }
        elseif (-not $RuleIds.Contains($Id)) { $TextHits.Add("$Id.$($Node.LocalName)") }
    }
    $Profiles = (@($Named | Sort-Object -Unique) | ForEach-Object { "'$_'" }) -join ', '
    if ($RuleIds.Count) {
        $Fix = "foreach (`$Id in '$($RuleIds -join "', '")') { Remove-CIPolicyRule -FilePath '$($XmlPath.Replace("'", "''"))' -Id `$Id }"
        $Rows.Add([pscustomobject]@{ Status = 'FAIL'; Check = "$Name user-profile rules"; Detail = "$($RuleIds.Count) FilePath rule(s) name the user profile $Profiles ($($RuleIds -join ', ')). They allow files for that one user only, carry the user and domain name into every enclave, and runtime FilePath rule protection ignores user-writable folders. Remove them on the reference device (Windows PowerShell 5.1, ConfigCI): $Fix - or in the App Control Wizard - then run this step again." })
    }
    $TextOnly = @($TextHits | Where-Object { $RuleIds -notcontains ($_ -replace '\.[^.]+$', '') } | Sort-Object -Unique)
    if ($TextOnly.Count) { $Rows.Add([pscustomobject]@{ Status = 'WARN'; Check = "$Name user-profile text"; Detail = "rule text names the user profile $Profiles ($($TextOnly -join ', ')). It changes nothing on the devices but discloses the name in every enclave - edit the text in the App Control Wizard." }) }
    if (-not $RuleIds.Count -and -not $TextOnly.Count) { $Rows.Add([pscustomobject]@{ Status = 'OK'; Check = "$Name portability"; Detail = 'no rule or rule text names a user profile (C:\Users\<name>)' }) }
    return , $Rows.ToArray()
}

# FilePath values of the policy's allow rules: what runtime FilePath rule protection checks on every device
function Get-WdacFilePathRules([string]$XmlPath) {
    $Doc = New-Object System.Xml.XmlDocument; $Doc.Load($XmlPath)
    return , @($Doc.SiPolicy.FileRules.ChildNodes | Where-Object { $_.LocalName -eq 'Allow' -and $_.GetAttribute('FilePath') } | ForEach-Object { $_.GetAttribute('FilePath') } | Sort-Object -Unique)
}

# Runtime FilePath rule protection: Windows ignores a FilePath rule whose folder standard users can write to, so the files there are
# BLOCKED under Enforce. Checks each rule folder (and its parents, not the drive root, where users may create folders by default) on
# the computer it runs on - locally with &, or remotely with Invoke-Command, so it is self-contained. Write = write data/add file,
# append data/add folder, delete, change permissions, take ownership, GENERIC_WRITE or GENERIC_ALL, granted to anyone other than
# SYSTEM, TrustedInstaller, CREATOR OWNER and the administrator groups (the same rule 4_merge_audit_base_and_events_policies.ps1
# applies to -AdditionalFolderRules). Returns one row per folder: Folder, Rules, Exists, Writers.
$WdacFilePathFolderCheck = {
    param([string[]]$RulePaths)
    $WriteMask = 0x2 -bor 0x4 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    $Admins = '(^|\\)(SYSTEM|TrustedInstaller|CREATOR OWNER|Administrators|Domain Admins|Enterprise Admins)$'
    $ByFolder = [ordered]@{}
    foreach ($Rule in @($RulePaths | Where-Object { $_ })) {
        $Path = $Rule
        foreach ($Macro in @(@('%OSDRIVE%', $env:SystemDrive), @('%WINDIR%', $env:SystemRoot), @('%SYSTEM32%', (Join-Path $env:SystemRoot 'System32')))) {
            if ($Path.StartsWith($Macro[0], [StringComparison]::OrdinalIgnoreCase)) { $Path = $Macro[1] + $Path.Substring($Macro[0].Length) }
        }
        $Star = $Path.IndexOf('*')
        $Folder = if ($Star -ge 0) { $Prefix = $Path.Substring(0, $Star); if ($Prefix.EndsWith('\')) { $Prefix.TrimEnd('\') } else { [IO.Path]::GetDirectoryName($Prefix) } }
                  elseif (Test-Path -LiteralPath $Path -PathType Container) { $Path.TrimEnd('\') }
                  else { [IO.Path]::GetDirectoryName($Path) }
        if (-not $Folder) { $Folder = $Path }
        if (-not $ByFolder.Contains($Folder)) { $ByFolder[$Folder] = New-Object System.Collections.Generic.List[string] }
        $ByFolder[$Folder].Add($Rule)
    }
    foreach ($Folder in $ByFolder.Keys) {
        $Exists = [bool](Test-Path -LiteralPath $Folder -PathType Container)
        $Writers = New-Object System.Collections.Generic.List[string]
        if ($Exists) {
            $Root = ([IO.Path]::GetPathRoot($Folder)).TrimEnd('\')
            $Dir = $Folder
            while ($Dir -and $Dir.TrimEnd('\') -ne $Root) {
                try {
                    foreach ($Ace in (Get-Acl -LiteralPath $Dir -ErrorAction Stop).Access) {
                        if ("$($Ace.AccessControlType)" -ne 'Allow' -or "$($Ace.IdentityReference)" -match $Admins) { continue }
                        if (([int]$Ace.FileSystemRights -band $WriteMask) -ne 0 -and -not $Writers.Contains("$($Ace.IdentityReference) on $Dir")) { $Writers.Add("$($Ace.IdentityReference) on $Dir") }
                    }
                }
                catch { $Writers.Add("ACL of $Dir unreadable: $($_.Exception.Message)") }
                $Dir = [IO.Path]::GetDirectoryName($Dir)
            }
        }
        [pscustomobject]@{ Folder = $Folder; Rules = $ByFolder[$Folder].ToArray(); Exists = $Exists; Writers = $Writers.ToArray() }
    }
}

# Option 18. Absent (the default): runtime FilePath rule protection is ON and Windows ignores a FilePath rule on a folder standard
# users can write to. Present: protection is OFF and every FilePath rule is honored - also on a user-writable folder, where anyone
# who can write a file can then run it. The policy keeps whatever its base carries; these checks only report what it means.
$WdacOption18 = 'Disabled:Runtime FilePath Rule Protection'
function Test-WdacFilePathProtectionOff($Options) { return (@($Options) -contains $WdacOption18) }

# Result rows for $WdacFilePathFolderCheck: one WARN per folder that is missing or user-writable, then one summary row.
#   -ProtectionOff: the policy carries option 18 (Test-WdacFilePathProtectionOff), so a user-writable rule folder is honored
function Add-WdacFolderCheckResults($List, $Rows, [string]$Prefix, [switch]$ProtectionOff) {
    $Rows = @($Rows | Where-Object { $_ })
    $Bad = 0
    foreach ($F in $Rows) {
        $What = "$($F.Folder) ($(@($F.Rules).Count) rule(s), e.g. $(@($F.Rules)[0]))"
        if (-not $F.Exists) { $Bad++; Add-WdacResult $List 'WARN' ("$Prefix FilePath folder").Trim() "$What does not exist on this computer - the rule allows nothing here" }
        elseif (@($F.Writers).Count) {
            $Bad++
            $Why = if ($ProtectionOff) { "and option 18 ($WdacOption18) is in the policy, so the rule IS honored: anyone who can write a file there can run it, also under Enforce. Remove write access for standard users in the image, or allow those files by publisher or hash and drop the FilePath rule." }
                   else { '- runtime FilePath rule protection ignores the rule, so files there are BLOCKED under Enforce. Remove write access for standard users in the image, or allow those files by publisher or hash.' }
            Add-WdacResult $List 'WARN' ("$Prefix FilePath folder").Trim() "$What is writable by $(@($F.Writers) -join '; ') $Why"
        }
    }
    $Mode = if ($ProtectionOff) { 'option 18 present: FilePath rules are honored on any folder' } else { 'runtime FilePath rule protection ON' }
    Add-WdacResult $List $(if ($Bad) { 'WARN' } else { 'OK' }) ("$Prefix FilePath folders").Trim() $(if ($Rows.Count) { "$($Rows.Count - $Bad) of $($Rows.Count) rule folder(s) admin-only$(if ($Bad) { "; $Bad need attention (rows above)" }) - $Mode" } else { 'the policy has no FilePath allow rules' })
}

# Win32_DeviceGuard values as people read them: 0 = OFF, 1 = AUDIT, 2 = ENFORCING (only 2 passes the STIG)
function Format-WdacCiStatus([int]$Value) { "$Value ($(switch ($Value) { 0 { 'OFF' } 1 { 'AUDIT' } 2 { 'ENFORCING' } default { 'UNKNOWN' } }))" }
function Format-WdacStig([int]$Kmci, [int]$Umci) { "V-243450 kernel $(Format-WdacCiStatus $Kmci) / V-243451 user $(Format-WdacCiStatus $Umci)" }

# The STIG verdict in colour, one line per control: 2 (ENFORCING) = compliant, green; 1 (AUDIT) = yellow; 0 (OFF) or anything
# else = red
function Write-WdacStigStatus([string]$Computer, [int]$Kmci, [int]$Umci) {
    Write-Host "STIG check on $Computer (Win32_DeviceGuard):"
    foreach ($S in @(@('V-243450', 'kernel-mode code integrity', $Kmci), @('V-243451', 'user-mode code integrity  ', $Umci))) {
        $V = [int]$S[2]
        $Verdict, $Color = switch ($V) {
            2 { 'COMPLIANT', 'Green' }
            1 { 'AUDIT - logs only, not compliant until Enforce', 'Yellow' }
            default { 'NOT COMPLIANT - App Control is not active', 'Red' }
        }
        Write-Host ('  {0} {1}  {2}  {3}' -f $S[0], $S[1], (Format-WdacCiStatus $V), $Verdict) -ForegroundColor $Color
    }
}

# PASS / WARN / FAIL result tables
function New-WdacResults { return , (New-Object System.Collections.Generic.List[object]) }
function Add-WdacResult($List, [string]$Status, [string]$Check, [string]$Detail) { $List.Add([pscustomobject]@{ Status = $Status; Check = $Check; Detail = $Detail }) }
function Write-WdacResults($List, $Cfg, [string]$Title) {
    $Csv = Join-Path $Cfg.LogDir "$($Cfg.ScriptName)-$($Cfg.Stamp).csv"
    $List | Format-Table -AutoSize -Wrap | Out-String -Width 230 | Write-Host
    $List | Export-Csv -LiteralPath $Csv -NoTypeInformation
    $Fail = @($List | Where-Object { $_.Status -eq 'FAIL' }).Count
    $Warn = @($List | Where-Object { $_.Status -eq 'WARN' }).Count
    if ($Fail) { Write-Host "$($Title): FAILED - $Fail fail, $Warn warning(s). Results: $Csv" -ForegroundColor Red }
    elseif ($Warn) { Write-Host "$($Title): PASSED with $Warn warning(s). Results: $Csv" -ForegroundColor Yellow }
    else { Write-Host "$($Title): PASSED. Results: $Csv" -ForegroundColor Green }
    return $Fail
}
