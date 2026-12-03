<#
.SYNOPSIS
    Screening logic behind 5_1_GPO_harvest_audit_events.ps1: turns the 3076 audit events of one published Audit package
    into de-conflicted allow rules, merges them into that package's policy and proves the result before it is written.

.DESCRIPTION
    Library dot-sourced by 5_1_GPO_harvest_audit_events.ps1 after WDAC-GPO-Common.ps1 (it uses Add-WdacResult,
    Confirm-WdacChange, Get-WdacPolicyOptions, Get-WdacMissingRules and Get-WdacPortabilityFindings from there) and by
    tests\Test-WdacHarvest.ps1. It has no param() block. No Active Directory, no GPO and no App Control change in here:
    the functions read event records and policy XML, call the rule worker (WDAC-Harvest-Worker.ps1, Windows PowerShell 5.1)
    and write files only under the folders they are given, so tests can drive them with recorded events and a scratch folder.

    What a harvest does with the audit events (3076) of ONE published Audit package (matched by PolicyGUID + PolicyID label):
      1. joins each 3076 to its 3089 signature record(s) by Correlation ActivityID;
      2. de-conflicts: one entry per file across all its events and hashes, kernel vs user signing scenario kept apart, files a
         DENY rule of the base matches set aside (an allow rule never beats a deny), -ExcludedAppPattern files left out;
      3. builds allow rules: from the file itself with ConfigCI (-Level / -Fallback) when it is on disk, else Hash rules from the
         event's Authenticode hashes (Microsoft: "the event log should have sufficient information to allow these files by
         manually editing the policy XML", checked against cipolicy.xsd);
      4. merges them into the Audit package's own policy (base FIRST), restores the base's options and settings exactly, strips
         user names from rule text, and proves the result (identity, options, every base rule still there, schema, compile).
    Event data is untrusted: a path from an event is only ever a -LiteralPath / -DriverFilePath value, never part of a command.

    Functions (Name - purpose):
      Invoke-WdacHarvest          - the whole decision: events -> plan -> rules -> gate -> Base-Audit-Merged.xml or
                                    Base-Enforce.xml, plus the harvest record
      Get-WdacDeviceMap           - \Device\HarddiskVolumeN -> drive letter, for ConvertTo-WdacDosPath
      ConvertTo-WdacDosPath       - a path as CodeIntegrity logs it -> a drive path
      ConvertTo-WdacPortablePath  - C:\Users\<name>\... -> %USERPROFILE%\...
      Get-WdacEventData           - EventData of one record as Name -> text
      ConvertFrom-WdacCiEvents    - 3076 records joined to their 3089 signature records
      ConvertFrom-WdacMsiEvents   - 8028 / 8039 events of the policy (reported, no rules)
      Get-WdacDenyIndex           - the deny rules of the base, indexed by hash and file attributes
      Find-WdacDenyRule           - the deny rule an audit event hits, if any
      Get-WdacHarvestPlan         - one item per file: FromFile | FromEvent | Denied | Excluded
      Invoke-WdacRuleWorker       - runs WDAC-Harvest-Worker.ps1 in powershell.exe (ConfigCI rules + Merge-CIPolicy)
      Add-WdacEventHashRules      - SHA1 / SHA256 Hash allow rules from event data
      Complete-WdacMergedPolicy   - the base's options, settings and HVCI value back; no user names in FriendlyName
      Test-WdacPolicySchema       - validation against cipolicy.xsd
      Test-WdacHarvestOutput      - the gate every harvested policy passes before it is written
      Write-WdacHarvestEvidence   - harvest-evidence.csv / .md
      Save-WdacHarvestRecord      - harvest.json (and latest.json)
      Backup-WdacFile             - keeps a copy of a file before it is replaced

    Conventions: results go to the caller's list (Add-WdacResult rows); a failure throws 'STOP: ... Nothing was written.';
    policy GUIDs are compared without braces and case-insensitively; helpers that end in 'return , @(...)' return ONE
    array (assign it directly). Rule FriendlyNames and the evidence files carry %USERPROFILE% instead of a user-profile
    name, and the evidence timestamps use the round-trip format ('o'). Runs in Windows PowerShell 5.1 and PowerShell 7: the ConfigCI cmdlets called here (Set-CIPolicyIdInfo,
    Set-RuleOption, ConvertFrom-CIPolicy) come from the caller's Import-WdacModule ConfigCI, while the ConfigCI rule objects
    are built only in the Windows PowerShell 5.1 worker. The file is ASCII-only.

.EXAMPLE
    . "$PSScriptRoot\WDAC-GPO-Common.ps1"
    . "$PSScriptRoot\WDAC-Harvest.ps1"
    Loads the helpers the way 5_1_GPO_harvest_audit_events.ps1 does: WDAC-GPO-Common.ps1 first.

.EXAMPLE
    $Records = @(Get-WinEvent -FilterHashtable @{ LogName = $WdacCiLog; Id = 3076, 3089; StartTime = (Get-Date).AddHours(-8) } -ErrorAction SilentlyContinue)
    $Events = ConvertFrom-WdacCiEvents $Records (Get-WdacDeviceMap)
    $Plan = Get-WdacHarvestPlan $Events (Get-WdacDenyIndex 'C:\WDAC\Source\Base-Audit.xml') ''
    $Plan | Format-Table Action, Display, Flags
    Read-only preview of the last 8 hours: what each audited file (of any policy) would get. Writes nothing.

.EXAMPLE
    $Rec = Invoke-WdacHarvest $C
    $Rec.Result
    The whole screening with the input hashtable 5_1_GPO_harvest_audit_events.ps1 builds (keys: see the comment above
    Invoke-WdacHarvest). Result is Clean, RulesBuilt or Gaps; the record is also saved as harvest.json and, except for a
    -ReportOnly preview, latest.json.

.NOTES
    File:      WDAC-Harvest.ps1
    Role:      library, dot-sourced by 5_1_GPO_harvest_audit_events.ps1 (after WDAC-GPO-Common.ps1) and
               tests\Test-WdacHarvest.ps1
    Authors:   dcodev1702 (co-author: Claude Opus 5.5)
    Created:   2026-12-01
    Updated:   2026-12-01
    Requires:  Windows PowerShell 5.1 or PowerShell 7 (the rule worker always runs in Windows PowerShell 5.1).
               WDAC-GPO-Common.ps1 loaded first; ConfigCI imported by the caller; WDAC-Harvest-Worker.ps1 (path passed in
               by the caller); %windir%\schemas\CodeIntegrity\cipolicy.xsd for the schema check.
    Repo:      https://github.com/dcodev1702/WDAC-Win11-PAW-STIG (gpo/scripts)

.LINK
    https://github.com/dcodev1702/WDAC-Win11-PAW-STIG/blob/main/gpo/README.md
#>


# Policy XML namespace (for XPath), the event logs 5_1 reads, and the rule levels it offers (-Level / -Fallback)
$WdacSiNs = 'urn:schemas-microsoft-com:sipolicy'
$WdacCiLog = 'Microsoft-Windows-CodeIntegrity/Operational'
$WdacMsiLog = 'Microsoft-Windows-AppLocker/MSI and Script'
$WdacRuleLevels = @('FilePublisher', 'SignedVersion', 'Publisher', 'Hash')
# A user-profile folder in a path or in rule text (Public / Default profiles are shared, not a person):
# an optional \\?\ prefix and drive, then \Users\<name> up to the next \, * or double quote
$WdacProfileRx = '(?i)(?:\\\\\?\\)?(?:[A-Z]:)?\\Users\\(?!(?:Public|Default|Default User|All Users)(?:\\|$))[^\\*"]+'

# QueryDosDevice (kernel32) maps a drive letter to its \Device\HarddiskVolumeN name. A type cannot be added twice in one
# session, so a second dot-source skips it.
if (-not ('WdacHarvest.Dos' -as [type])) {
    Add-Type -Namespace WdacHarvest -Name Dos -MemberDefinition '[DllImport("kernel32.dll", CharSet=CharSet.Unicode)] public static extern uint QueryDosDevice(string lpDeviceName, System.Text.StringBuilder lpTargetPath, int ucchMax);'
}

# \Device\HarddiskVolumeN -> drive letter, for this computer's file-system drives with a letter (C:, D:, ...)
function Get-WdacDeviceMap {
    $Map = @{}
    foreach ($Drive in @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Z]:\\$' })) {
        $Sb = New-Object System.Text.StringBuilder 512
        if ([WdacHarvest.Dos]::QueryDosDevice($Drive.Name + ':', $Sb, 512)) { $Map[$Sb.ToString()] = $Drive.Name + ':' }
    }
    return $Map
}

# A path as CodeIntegrity logs it (\Device\HarddiskVolume3\..., \??\C:\..., \SystemRoot\..., System32\...) as a drive path
function ConvertTo-WdacDosPath([string]$Path, [hashtable]$DeviceMap) {
    $P = "$Path"
    # Drop the NT \??\ prefix; \SystemRoot\ (12 characters) and a bare System32\ map to %SystemRoot%; a path with no
    # known prefix is returned unchanged
    if ($P.StartsWith('\??\')) { $P = $P.Substring(4) }
    if ($P -match '^(?i)\\SystemRoot\\') { return (Join-Path $env:SystemRoot $P.Substring(12)) }
    foreach ($Dev in @($DeviceMap.Keys)) { if ($P.StartsWith("$Dev\", [StringComparison]::OrdinalIgnoreCase)) { return $DeviceMap[$Dev] + $P.Substring($Dev.Length) } }
    if ($P -match '^(?i)system32\\') { return (Join-Path $env:SystemRoot $P) }
    return $P
}

# Text without user names: C:\Users\<name>\... -> %USERPROFILE%\... (policy rule text, evidence and console output alike)
function ConvertTo-WdacPortablePath([string]$Text) {
    if (-not $Text) { return $Text }
    return [regex]::Replace($Text, $WdacProfileRx, '%USERPROFILE%')
}

# EventData of one record as Name -> text
function Get-WdacEventData($Record) {
    $Map = @{}
    # Each <Data Name="..."> element; '#text' is its value in PowerShell's XML adapter
    foreach ($Item in @(([xml]$Record.ToXml()).Event.EventData.Data)) { if ($Item) { $Map["$($Item.Name)"] = "$($Item.'#text')" } }
    return $Map
}

# 3076 records joined to their 3089 signature records (Correlation ActivityID). One object per 3076; returns ONE array.
function ConvertFrom-WdacCiEvents($Records, [hashtable]$DeviceMap) {
    # 3089 records by ActivityId: one 3076 can have several (one per signature)
    $Sig = @{}
    foreach ($Rec in @($Records | Where-Object { $_ -and $_.Id -eq 3089 })) {
        $Key = "$($Rec.ActivityId)"
        if (-not $Key -or $Key -eq [guid]::Empty.ToString()) { continue }
        if (-not $Sig.ContainsKey($Key)) { $Sig[$Key] = New-Object System.Collections.Generic.List[object] }
        $D = Get-WdacEventData $Rec
        $Sig[$Key].Add([pscustomobject]@{ Publisher = $D['PublisherName']; Issuer = $D['IssuerName']; PublisherTBS = $D['PublisherTBSHash']; IssuerTBS = $D['IssuerTBSHash']; NotValidAfter = $D['NotValidAfter']; VerificationError = $D['VerificationError'] })
    }
    $Out = New-Object System.Collections.Generic.List[object]
    foreach ($Rec in @($Records | Where-Object { $_ -and $_.Id -eq 3076 })) {
        $D = Get-WdacEventData $Rec
        $Key = "$($Rec.ActivityId)"
        $All = if ($Sig.ContainsKey($Key)) { $Sig[$Key].ToArray() } else { @() }
        # Only signatures with a real publisher count ('Unknown' = not signed)
        $Signed = @($All | Where-Object { $_.Publisher -and $_.Publisher -ne 'Unknown' })
        # SI Signing Scenario 0 = kernel (131), anything else = user (12). Hashes in upper case as policy XML stores them;
        # PolicyGUID in lower case without braces
        $Out.Add([pscustomobject]@{
            Time             = $Rec.TimeCreated
            RecordId         = $Rec.RecordId
            ActivityId       = $Key
            File             = (ConvertTo-WdacDosPath $D['File Name'] $DeviceMap)
            Process          = (ConvertTo-WdacDosPath $D['Process Name'] $DeviceMap)
            Scenario         = $(if ($D['SI Signing Scenario'] -eq '0') { 'Kernel' } else { 'User' })
            ScenarioId       = $D['SI Signing Scenario']
            Sha1             = "$($D['SHA1 Hash'])".ToUpperInvariant()
            Sha256           = "$($D['SHA256 Hash'])".ToUpperInvariant()
            Sha1Flat         = "$($D['SHA1 Flat Hash'])".ToUpperInvariant()
            Sha256Flat       = "$($D['SHA256 Flat Hash'])".ToUpperInvariant()
            OriginalFileName = $D['OriginalFileName']
            InternalName     = $D['InternalName']
            FileDescription  = $D['FileDescription']
            ProductName      = $D['ProductName']
            FileVersion      = $D['FileVersion']
            UserWriteable    = ($D['UserWriteable'] -eq 'true')
            PolicyName       = $D['PolicyName']
            PolicyId         = $D['PolicyID']
            PolicyGuid       = "$($D['PolicyGUID'])".Trim().Trim('{}').ToLowerInvariant()
            PolicyHash       = "$($D['PolicyHash'])".ToUpperInvariant()
            SignatureErrors  = @($All | ForEach-Object { $_.VerificationError } | Where-Object { $_ -and $_ -notmatch '^(0x)?0+$' } | Sort-Object -Unique)
            Signers          = $Signed
            Publisher        = (@($Signed | ForEach-Object { $_.Publisher } | Select-Object -Unique) -join ' | ')
            Issuer           = (@($Signed | ForEach-Object { $_.Issuer } | Select-Object -Unique) -join ' | ')
        })
    }
    return , $Out.ToArray()
}

# MSI / script (8028) and packaged-app (8039) audit events of one policy: reported, never turned into rules here.
# Returns ONE array of { Id, Time, File }.
function ConvertFrom-WdacMsiEvents($Records, [string]$PolicyGuid) {
    $Guid = "$PolicyGuid".Trim('{}').ToLowerInvariant()
    $Out = New-Object System.Collections.Generic.List[object]
    foreach ($Rec in @($Records | Where-Object { $_ -and $_.Id -in 8028, 8039 })) {
        $D = Get-WdacEventData $Rec
        # An event of another policy is skipped; one without a PolicyGUID is kept
        $G = "$($D['PolicyGUID'])".Trim().Trim('{}').ToLowerInvariant()
        if ($G -and $G -ne $Guid) { continue }
        # The first field that names the file or package
        $File = @($D['FilePath'], $D['File Name'], $D['PackageFullName'], $D['Package']) | Where-Object { $_ } | Select-Object -First 1
        $Out.Add([pscustomobject]@{ Id = $Rec.Id; Time = $Rec.TimeCreated; File = "$File" })
    }
    return , $Out.ToArray()
}

# The deny rules of a policy, indexed for Find-WdacDenyRule: deny hashes, deny file-attribute rules and the file attributes of
# denied signers, each with the signing scenarios (131 kernel / 12 user) that reference it
function Get-WdacDenyIndex([string]$XmlPath) {
    $Doc = New-Object System.Xml.XmlDocument; $Doc.Load($XmlPath)
    $Ns = New-Object System.Xml.XmlNamespaceManager $Doc.NameTable; $Ns.AddNamespace('s', $WdacSiNs)
    # File rule ID -> the signing scenario values (131 / 12) that reference it
    $RefScen = @{}
    foreach ($Sc in @($Doc.SelectNodes('/s:SiPolicy/s:SigningScenarios/s:SigningScenario', $Ns))) {
        foreach ($F in @($Sc.SelectNodes('s:ProductSigners/s:FileRulesRef/s:FileRuleRef', $Ns))) { $Id = $F.GetAttribute('RuleID'); if (-not $RefScen.ContainsKey($Id)) { $RefScen[$Id] = @() }; $RefScen[$Id] += $Sc.GetAttribute('Value') }
    }
    $HashIds = @{}
    $Names = New-Object System.Collections.Generic.List[object]
    # Tolerant [version] parse: a missing or unparsable value gives $null (no bound)
    $ToVer = { param($T) $V = $null; if ($T) { try { $V = [version]$T } catch { } }; $V }
    # Deny rules: by hash (upper case), and by file attributes with their version range
    foreach ($R in @($Doc.SelectNodes('/s:SiPolicy/s:FileRules/s:Deny', $Ns))) {
        $Id = $R.GetAttribute('ID'); $Sc = if ($RefScen.ContainsKey($Id)) { $RefScen[$Id] } else { @() }
        if ($R.GetAttribute('Hash')) { $HashIds[$R.GetAttribute('Hash').ToUpperInvariant()] = [pscustomobject]@{ Id = $Id; Scenarios = $Sc } }
        foreach ($A in 'FileName', 'InternalName', 'FileDescription', 'ProductName') {
            if ($R.GetAttribute($A)) { $Names.Add([pscustomobject]@{ Id = $Id; Kind = 'deny rule'; Attr = $A; Value = $R.GetAttribute($A); Min = (& $ToVer $R.GetAttribute('MinimumFileVersion')); Max = (& $ToVer $R.GetAttribute('MaximumFileVersion')); Publisher = ''; Scenarios = $Sc }) }
        }
    }
    $Attribs = @{}
    foreach ($F in @($Doc.SelectNodes('/s:SiPolicy/s:FileRules/s:FileAttrib', $Ns))) { $Attribs[$F.GetAttribute('ID')] = $F }
    $Signers = @{}
    foreach ($S in @($Doc.SelectNodes('/s:SiPolicy/s:Signers/s:Signer', $Ns))) { $Signers[$S.GetAttribute('ID')] = $S }
    # Denied signers: the file attributes they reference, with the signer's CertPublisher and the scenario that denies it
    foreach ($Sc in @($Doc.SelectNodes('/s:SiPolicy/s:SigningScenarios/s:SigningScenario', $Ns))) {
        foreach ($DS in @($Sc.SelectNodes('s:ProductSigners/s:DeniedSigners/s:DeniedSigner', $Ns))) {
            $S = $Signers[$DS.GetAttribute('SignerId')]
            if (-not $S) { continue }
            $Pub = ''; $P = $S.SelectSingleNode('s:CertPublisher', $Ns); if ($P) { $Pub = $P.GetAttribute('Value') }
            foreach ($Ref in @($S.SelectNodes('s:FileAttribRef', $Ns))) {
                $F = $Attribs[$Ref.GetAttribute('RuleID')]
                if (-not $F) { continue }
                foreach ($A in 'FileName', 'InternalName', 'FileDescription', 'ProductName') {
                    if ($F.GetAttribute($A)) { $Names.Add([pscustomobject]@{ Id = $S.GetAttribute('ID'); Kind = 'denied signer'; Attr = $A; Value = $F.GetAttribute($A); Min = (& $ToVer $F.GetAttribute('MinimumFileVersion')); Max = (& $ToVer $F.GetAttribute('MaximumFileVersion')); Publisher = $Pub; Scenarios = @($Sc.GetAttribute('Value')) }) }
                }
            }
        }
    }
    return [pscustomobject]@{ HashIds = $HashIds; Names = $Names.ToArray() }
}

# The deny rule of the base that matches one audit event, or '' (hash of the file, or file attributes + version range, scenario-aware)
function Find-WdacDenyRule($Ev, $Index) {
    $Scen = if ($Ev.Scenario -eq 'Kernel') { '131' } else { '12' }
    # Any of the event's four hashes; a deny rule that no scenario references counts in every scenario
    foreach ($H in @($Ev.Sha1, $Ev.Sha256, $Ev.Sha1Flat, $Ev.Sha256Flat)) {
        if ($H -and $Index.HashIds.ContainsKey($H)) { $Hit = $Index.HashIds[$H]; if (@($Hit.Scenarios).Count -eq 0 -or @($Hit.Scenarios) -contains $Scen) { return "$($Hit.Id) (deny rule, file hash)" } }
    }
    # File attributes: case-insensitive name match, the denied signer's publisher among the event's signers, and the file
    # version inside Min..Max (each bound only checked when both the bound and the event's version are known)
    $Ver = $null; if ($Ev.FileVersion) { try { $Ver = [version]$Ev.FileVersion } catch { } }
    foreach ($N in $Index.Names) {
        if (@($N.Scenarios).Count -and @($N.Scenarios) -notcontains $Scen) { continue }
        $Have = switch ($N.Attr) { 'FileName' { $Ev.OriginalFileName } 'InternalName' { $Ev.InternalName } 'FileDescription' { $Ev.FileDescription } 'ProductName' { $Ev.ProductName } }
        if (-not $Have -or $Have -ine $N.Value) { continue }
        if ($N.Publisher -and @($Ev.Signers | Where-Object { $_.Publisher -ieq $N.Publisher }).Count -eq 0) { continue }
        if ($Ver -and $N.Min -and $Ver -lt $N.Min) { continue }
        if ($Ver -and $N.Max -and $Ver -gt $N.Max) { continue }
        return "$($N.Id) ($($N.Kind), $($N.Attr) $($N.Value))"
    }
    return ''
}

# De-conflicted plan: one item per file. Action = FromFile (rule from the file on disk) | FromEvent (hash rules from the event) |
# Denied (a deny rule of the base matches - an allow rule cannot help) | Excluded (-ExcludedAppPattern).
# Returns ONE array, sorted by Action and file.
function Get-WdacHarvestPlan($Events, $DenyIndex, [string]$ExcludedAppPattern, [switch]$MatchAuditedFile) {
    $Items = New-Object System.Collections.Generic.List[object]
    # One group per file path (case-insensitive); the newest event supplies the file's details
    foreach ($G in @($Events | Group-Object { "$($_.File)".ToLowerInvariant() })) {
        $Evs = @($G.Group | Sort-Object Time)
        $Last = $Evs[-1]
        $File = "$($Last.File)"
        $Scen = @($Evs | ForEach-Object { $_.Scenario } | Sort-Object -Unique)
        # Unique (scenario, SHA256, SHA1) hashes: kernel and user stay apart for Add-WdacEventHashRules
        $Hashes = @($Evs | Where-Object { $_.Sha1 -or $_.Sha256 } | ForEach-Object { [pscustomobject]@{ Sha1 = $_.Sha1; Sha256 = $_.Sha256; Scenario = $_.Scenario } } | Sort-Object Scenario, Sha256, Sha1 -Unique)
        $Flat = @($Evs | ForEach-Object { $_.Sha256Flat } | Where-Object { $_ } | Sort-Object -Unique)
        $Signed = @($Evs | Where-Object { $_.Publisher }).Count -gt 0
        $Pub = (@($Evs | ForEach-Object { $_.Publisher } | Where-Object { $_ } | Select-Object -Unique) -join ' | ')
        $Iss = (@($Evs | ForEach-Object { $_.Issuer } | Where-Object { $_ } | Select-Object -Unique) -join ' | ')
        # Flags shown in the proposed list and the evidence, so the operator can judge before answering Y
        $Flags = New-Object System.Collections.Generic.List[string]
        if ($Scen -contains 'Kernel') { $Flags.Add('kernel') }
        if (-not $Signed) { $Flags.Add('unsigned') }
        if (@($Evs | Where-Object { $_.UserWriteable }).Count) { $Flags.Add('user-writable') }
        if ($File -match $WdacProfileRx) { $Flags.Add('user profile') }
        if ($File -match '(?i)\\(Temp|INetCache|Downloads)\\') { $Flags.Add('temporary or download folder') }
        # A path from an event is untrusted: one with wildcard characters, or without a drive letter, is never opened.
        # Unchanged = the flat SHA256 (whole-file hash) of one of its events equals the file's SHA256 now.
        $Wild = $File -match '[\[\]\*\?]'
        $OnDisk = $false
        if (-not $Wild -and $File -match '^[A-Za-z]:\\') { try { $OnDisk = Test-Path -LiteralPath $File -PathType Leaf } catch { $OnDisk = $false } }
        $DiskHash = ''
        if ($OnDisk) { try { $DiskHash = (Get-FileHash -LiteralPath $File -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $Flags.Add('could not read file hash') } }
        $Same = $DiskHash -and $Flat -contains $DiskHash
        $Exact = $Same -and @($Evs | Where-Object Sha256Flat -ne $DiskHash).Count -eq 0
        if ($MatchAuditedFile -and -not $Exact) { $Same = $false }
        if ($Wild) { $Flags.Add('wildcard characters in the path') }
        if (-not $OnDisk) { $Flags.Add('not on disk') } elseif (-not $Same) { $Flags.Add('changed since the event') }
        $SigErrors = @($Evs | ForEach-Object { $_.SignatureErrors } | Sort-Object -Unique)
        if ($SigErrors.Count) { $Flags.Add("signature verification codes: $($SigErrors -join ', ')") }
        # -ExcludedAppPattern is tested against the path, original file name, product, publisher and process
        $Excluded = $false
        if ($ExcludedAppPattern) { foreach ($T in @($File, $Last.OriginalFileName, $Last.ProductName, $Pub, $Last.Process)) { if ($T -and $T -match $ExcludedAppPattern) { $Excluded = $true } } }
        $Deny = ''
        foreach ($E in $Evs) { $Deny = Find-WdacDenyRule $E $DenyIndex; if ($Deny) { break } }
        # Precedence: Excluded, then Denied, then FromFile (on disk), else FromEvent (hash rules from the event)
        # A disk rule cannot stand in for another observed revision or signing scenario.
        $CanUseDisk = $OnDisk -and (-not $MatchAuditedFile -or ($Exact -and $Scen.Count -eq 1 -and ($File -notlike '*.sys' -or $Scen[0] -eq 'Kernel')))
        $Action = if ($Excluded) { 'Excluded' } elseif ($Deny) { 'Denied' } elseif ($CanUseDisk) { 'FromFile' } else { 'FromEvent' }
        $Items.Add([pscustomobject]@{
            Key = $G.Name; File = $File; Display = (ConvertTo-WdacPortablePath $File); Action = $Action; Level = ''; Rules = 0; Note = ''
            Flags = $Flags.ToArray(); Scenarios = $Scen; Signed = $Signed; Publisher = $Pub; Issuer = $Iss; DenyRule = $Deny
            OriginalFileName = $Last.OriginalFileName; ProductName = $Last.ProductName; FileVersion = $Last.FileVersion
            Process = (ConvertTo-WdacPortablePath $Last.Process); Events = $Evs.Count; FirstSeen = $Evs[0].Time; LastSeen = $Last.Time
            Hashes = $Hashes; Sha256 = $Last.Sha256
            ExpectedFlatHash = $(if ($MatchAuditedFile -and $CanUseDisk) { $DiskHash } else { '' })
            MissingEventHash = [bool](@($Evs | Where-Object { $_.Sha1 -notmatch '^[A-F0-9]{40}$' -and $_.Sha256 -notmatch '^[A-F0-9]{64}$' }).Count)
        })
    }
    return , @($Items.ToArray() | Sort-Object Action, Display)
}

# Runs WDAC-Harvest-Worker.ps1 in Windows PowerShell 5.1: ConfigCI rules for the files on disk, merged into the base (base FIRST).
# Returns the worker's result (Files[] per item, EventsXml, MergedXml). Throws STOP when the worker fails.
function Invoke-WdacRuleWorker([string]$WorkerPath, [string]$WorkDir, [string]$BaseXml, [string]$Level, [string[]]$Fallback, $Items) {
    # Always powershell.exe 5.1: ConfigCI rule objects do not survive the PowerShell 7 compatibility session
    $Ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $Ps)) { throw 'STOP: Windows PowerShell 5.1 (powershell.exe) was not found - the rule worker needs it for ConfigCI. Nothing was written.' }
    if (-not (Test-Path -LiteralPath $WorkerPath -PathType Leaf)) { throw "STOP: $WorkerPath not found - copy the whole scripts folder. Nothing was written." }
    # The file paths travel in a JSON request file, never on a command line
    $Req = [ordered]@{
        Level = $Level; Fallback = @($Fallback); BaseXml = $BaseXml
        EventsXml = (Join-Path $WorkDir 'events-rules.xml'); MergedXml = (Join-Path $WorkDir 'merged.xml'); ResultJson = (Join-Path $WorkDir 'worker-result.json')
        # Kernel = the events saw the file in the kernel scenario: the worker builds a driver's rules on its own (see the worker)
        Files = @($Items | ForEach-Object { [ordered]@{ Key = $_.Key; Path = $_.File; Kernel = (@($_.Scenarios) -contains 'Kernel'); ExpectedFlatHash = "$($_.ExpectedFlatHash)" } })
    }
    $ReqFile = Join-Path $WorkDir 'worker-request.json'
    # UTF-8 WITH a BOM: Windows PowerShell 5.1 reads a BOM-less file as ANSI and would mangle non-ASCII paths
    [IO.File]::WriteAllText($ReqFile, ($Req | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($true)))
    # Arguments passed as separate values; stderr is merged into $Out for the STOP message. Success needs exit code 0 AND
    # Ok in the result JSON.
    $Out = & $Ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $WorkerPath -RequestJson $ReqFile 2>&1
    $Code = $LASTEXITCODE
    if (-not (Test-Path -LiteralPath $Req.ResultJson)) { throw "STOP: the rule worker wrote no result (exit $Code): $((@($Out) | Out-String).Trim()) Nothing was written." }
    $Res = Get-Content -LiteralPath $Req.ResultJson -Raw | ConvertFrom-Json
    if ($Code -ne 0 -or -not $Res.Ok) { throw "STOP: the rule worker failed (exit $Code): $($Res.Error) Nothing was written." }
    return $Res
}

# Schema check against %windir%\schemas\CodeIntegrity\cipolicy.xsd. Returns the messages (none = valid) as ONE array;
# a missing schema file is itself a message.
function Test-WdacPolicySchema([string]$XmlPath) {
    $Xsd = Join-Path $env:SystemRoot 'schemas\CodeIntegrity\cipolicy.xsd'
    if (-not (Test-Path -LiteralPath $Xsd)) { return , @("schema not found: $Xsd") }
    $Set = New-Object System.Xml.XmlReaderSettings
    $Set.ValidationType = [System.Xml.ValidationType]::Schema
    [void]$Set.Schemas.Add($WdacSiNs, $Xsd)
    $Msgs = New-Object System.Collections.Generic.List[string]
    # GetNewClosure: the handler keeps its own reference to $Msgs when the XmlReader calls it
    $Set.add_ValidationEventHandler({ param($S, $E) $Msgs.Add("$($E.Severity) line $($E.Exception.LineNumber): $($E.Message)") }.GetNewClosure())
    $Reader = [System.Xml.XmlReader]::Create($XmlPath, $Set)
    try { while ($Reader.Read()) { } } finally { $Reader.Close() }
    return , $Msgs.ToArray()
}

# Adds Hash allow rules from event data (SHA1 + SHA256 Authenticode hashes, as ConfigCI writes them) to the signing scenario the
# file was audited in. Skips a hash the policy already allows there. Returns the number of rules added per item key.
# Edits $Doc in memory only; throws STOP when the policy lacks the needed signing scenario.
function Add-WdacEventHashRules([System.Xml.XmlDocument]$Doc, $Items) {
    $Ns = New-Object System.Xml.XmlNamespaceManager $Doc.NameTable; $Ns.AddNamespace('s', $WdacSiNs)
    # Every ID already in the policy, so a new ID_ALLOW_HARVEST_<n> never collides
    $Ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($A in @($Doc.SelectNodes('//@ID', $Ns))) { [void]$Ids.Add($A.Value) }
    $FileRules = $Doc.SelectSingleNode('/s:SiPolicy/s:FileRules', $Ns)
    $Added = @{}
    $N = 0
    foreach ($It in @($Items)) {
        $Added[$It.Key] = 0
        foreach ($H in @($It.Hashes)) {
            $Val = if ($H.Scenario -eq 'Kernel') { '131' } else { '12' }
            $Sc = $Doc.SelectSingleNode("/s:SiPolicy/s:SigningScenarios/s:SigningScenario[@Value='$Val']", $Ns)
            if (-not $Sc) { throw "STOP: the base policy has no signing scenario $Val - it cannot take $($H.Scenario.ToLowerInvariant())-mode rules. Nothing was written." }
            $Ps = $Sc.SelectSingleNode('s:ProductSigners', $Ns)
            $Refs = $Ps.SelectSingleNode('s:FileRulesRef', $Ns)
            foreach ($Pair in @(@('Sha1', $H.Sha1, 40), @('Sha256', $H.Sha256, 64))) {
                $Hash = "$($Pair[1])"
                # Event data is untrusted: only hex digits of the right length (SHA1 40, SHA256 64) pass, which also makes
                # the value safe inside the XPath below
                if ($Hash -notmatch '^[0-9A-F]+$' -or $Hash.Length -ne $Pair[2]) { continue }
                # Already allowed: an Allow rule with this hash that this scenario references
                $Existing = @($Doc.SelectNodes("/s:SiPolicy/s:FileRules/s:Allow[@Hash='$Hash']", $Ns))
                $Covered = $false
                foreach ($X in $Existing) { if ($Refs -and $Refs.SelectSingleNode("s:FileRuleRef[@RuleID='$($X.GetAttribute('ID'))']", $Ns)) { $Covered = $true } }
                if ($Covered) { continue }
                do { $N++; $Id = "ID_ALLOW_HARVEST_$N" } while ($Ids.Contains($Id))
                [void]$Ids.Add($Id)
                # New Allow element in the policy namespace, plus its FileRuleRef in the scenario (FileRulesRef created if missing)
                $Rule = $Doc.CreateElement('Allow', $WdacSiNs)
                $Rule.SetAttribute('ID', $Id)
                $Rule.SetAttribute('FriendlyName', "$($It.Display) Hash $($Pair[0]) (from audit event)")
                $Rule.SetAttribute('Hash', $Hash)
                [void]$FileRules.AppendChild($Rule)
                if (-not $Refs) { $Refs = $Doc.CreateElement('FileRulesRef', $WdacSiNs); [void]$Ps.AppendChild($Refs) }
                $Ref = $Doc.CreateElement('FileRuleRef', $WdacSiNs); $Ref.SetAttribute('RuleID', $Id); [void]$Refs.AppendChild($Ref)
                $Added[$It.Key]++
            }
        }
    }
    return $Added
}

# Makes the merged policy carry exactly the base's options (Merge-CIPolicy unions them), settings and HVCI value, and removes user
# names from every FriendlyName. Saves to $OutXml.
function Complete-WdacMergedPolicy([System.Xml.XmlDocument]$Doc, [string]$BaseXml, [string]$OutXml) {
    $Base = New-Object System.Xml.XmlDocument; $Base.Load($BaseXml)
    $Ns = New-Object System.Xml.XmlNamespaceManager $Doc.NameTable; $Ns.AddNamespace('s', $WdacSiNs)
    $BNs = New-Object System.Xml.XmlNamespaceManager $Base.NameTable; $BNs.AddNamespace('s', $WdacSiNs)
    # The base's Rules, Settings and HvciOptions replace (or are added to) the merged policy's; a Settings block the base
    # does not have is removed
    foreach ($Name in 'Rules', 'Settings', 'HvciOptions') {
        $Mine = $Doc.SelectSingleNode("/s:SiPolicy/s:$Name", $Ns); $Theirs = $Base.SelectSingleNode("/s:SiPolicy/s:$Name", $BNs)
        if ($Theirs -and $Mine) { [void]$Doc.DocumentElement.ReplaceChild($Doc.ImportNode($Theirs, $true), $Mine) }
        elseif ($Theirs) { [void]$Doc.DocumentElement.AppendChild($Doc.ImportNode($Theirs, $true)) }
        elseif ($Mine) { [void]$Doc.DocumentElement.RemoveChild($Mine) }
    }
    foreach ($A in @($Doc.SelectNodes('//@FriendlyName', $Ns))) { $A.Value = ConvertTo-WdacPortablePath $A.Value }
    $Doc.Save($OutXml)
}

# The checks every harvested policy must pass before it is written. Adds rows to $Results; returns $true when none FAILED.
#   $Expect = 'Audit' (rules added, Audit Mode ON) or 'Enforce' (same rules as the base, Audit Mode OFF)
function Test-WdacHarvestOutput($Results, [string]$XmlPath, [string]$BaseXml, [string]$PolicyGuid, [ValidateSet('Audit', 'Enforce')][string]$Expect, [string]$WorkDir, [switch]$Standalone) {
    # Only the rows added by this call decide the return value
    $Before = $Results.Count
    $D = New-Object System.Xml.XmlDocument; $D.Load($XmlPath); $S = $D.SiPolicy
    $Name = Split-Path -Leaf $XmlPath
    # GUIDs compared without braces: callers pass '{GUID}' or the normalized 'guid' form
    $G = "$PolicyGuid".Trim().Trim('{}')
    # Identity: PolicyID = BasePolicyID = the policy GUID, and a base policy
    $Ok = ("$($S.PolicyID)".Trim('{}') -ieq $G -and "$($S.BasePolicyID)".Trim('{}') -ieq $G -and $S.PolicyType -eq 'Base Policy')
    Add-WdacResult $Results $(if ($Ok) { 'OK' } else { 'FAIL' }) "$Name identity" "PolicyID $($S.PolicyID) / BasePolicyID $($S.BasePolicyID) / $($S.PolicyType) - must be base policy {$($G.ToUpperInvariant())}"
    # These helpers return one array object (return , @(...)): assign them directly - @(Helper) would wrap it in a 1-item array
    # Options: exactly the base's (Enforce: minus Audit Mode), and Audit Mode present only for Audit
    $Want = Get-WdacPolicyOptions $BaseXml
    if ($Expect -eq 'Enforce') { $Want = @($Want | Where-Object { $_ -ne 'Enabled:Audit Mode' }) }
    $Have = Get-WdacPolicyOptions $XmlPath
    $Extra = @($Have | Where-Object { $Want -notcontains $_ }); $Gone = @($Want | Where-Object { $Have -notcontains $_ })
    $Ok = ($Extra.Count -eq 0 -and $Gone.Count -eq 0 -and (($Have -contains 'Enabled:Audit Mode') -eq ($Expect -eq 'Audit')))
    Add-WdacResult $Results $(if ($Ok) { 'OK' } else { 'FAIL' }) "$Name options" $(if ($Ok) { "the base's options$(if ($Expect -eq 'Enforce') { ' minus Audit Mode' }): $($Have -join ', ')" } else { "added: $(if ($Extra) { $Extra -join ', ' } else { '(none)' }); missing: $(if ($Gone) { $Gone -join ', ' } else { '(none)' })" })
    # Rules compared by content: no base rule lost; for Enforce, no rule added either
    $Lost = Get-WdacMissingRules $BaseXml $XmlPath
    Add-WdacResult $Results $(if ($Lost.Count -eq 0) { 'OK' } else { 'FAIL' }) "$Name keeps every base rule" $(if ($Lost.Count -eq 0) { 'every file rule, signer and scenario entry of the base is present (compared by content - Merge-CIPolicy renames IDs)' } else { "$($Lost.Count) base rule(s) missing, e.g. $($Lost[0])" })
    if ($Expect -eq 'Enforce') {
        $New = Get-WdacMissingRules $XmlPath $BaseXml
        Add-WdacResult $Results $(if ($New.Count -eq 0) { 'OK' } else { 'FAIL' }) "$Name same rules as the screened Audit" $(if ($New.Count -eq 0) { 'no rule added or removed - only Audit Mode differs' } else { "$($New.Count) rule(s) not in the screened Audit policy, e.g. $($New[0])" })
    }
    # Structure: every FileAttrib names something, and no rule / signer / EKU ID is used twice (local-name() XPath works
    # without a namespace manager)
    $BadAttribs = @($D.SelectNodes("//*[local-name()='FileAttrib']") | Where-Object { -not ($_.HasAttribute('FileName') -or $_.HasAttribute('InternalName') -or $_.HasAttribute('FileDescription') -or $_.HasAttribute('ProductName') -or $_.HasAttribute('PackageFamilyName') -or $_.HasAttribute('Hash') -or $_.HasAttribute('FilePath')) })
    Add-WdacResult $Results $(if ($BadAttribs.Count -eq 0) { 'OK' } else { 'FAIL' }) "$Name file attributes" $(if ($BadAttribs.Count -eq 0) { 'every FileAttrib names a file, product, package, hash or path' } else { "$($BadAttribs.Count) FileAttrib rule(s) without one (cannot be compiled): $(@($BadAttribs | ForEach-Object { $_.GetAttribute('ID') }) -join ', ')" })
    $Dup = @(@($D.SelectNodes("/*[local-name()='SiPolicy']/*[local-name()='FileRules' or local-name()='Signers' or local-name()='EKUs']/*/@ID") | ForEach-Object { $_.Value }) | Group-Object | Where-Object { $_.Count -gt 1 })
    Add-WdacResult $Results $(if ($Dup.Count -eq 0) { 'OK' } else { 'FAIL' }) "$Name unique rule IDs" $(if ($Dup.Count -eq 0) { 'no rule ID is used twice' } else { "duplicated: $(@($Dup | ForEach-Object { $_.Name }) -join ', ')" })
    $Msgs = Test-WdacPolicySchema $XmlPath
    Add-WdacResult $Results $(if ($Msgs.Count -eq 0) { 'OK' } else { 'FAIL' }) "$Name schema" $(if ($Msgs.Count -eq 0) { 'valid against %windir%\schemas\CodeIntegrity\cipolicy.xsd' } else { "$($Msgs.Count) message(s), e.g. $($Msgs[0])" })
    if (-not $Standalone) {
        foreach ($F in (Get-WdacPortabilityFindings $XmlPath)) { Add-WdacResult $Results $F.Status $F.Check $F.Detail }
    }
    # Compile test into the work folder; the .cip is never deployed
    $Cip = Join-Path $WorkDir ([IO.Path]::GetFileNameWithoutExtension($XmlPath) + '-compile-test.cip')
    try { ConvertFrom-CIPolicy -XmlFilePath $XmlPath -BinaryFilePath $Cip -ErrorAction Stop | Out-Null; $Bytes = (Get-Item -LiteralPath $Cip).Length; Add-WdacResult $Results 'OK' "$Name compiles" "ConvertFrom-CIPolicy test: $Bytes bytes (scratch copy, not deployed)" }
    catch { Add-WdacResult $Results 'FAIL' "$Name compiles" "ConvertFrom-CIPolicy: $($_.Exception.Message)" }
    return (@($Results | Select-Object -Skip $Before | Where-Object { $_.Status -eq 'FAIL' }).Count -eq 0)
}

# Evidence of a harvest: one row per planned file (CSV + Markdown), user names removed. Returns the two paths (Csv, Md).
function Write-WdacHarvestEvidence($Items, [string]$Folder, [string]$Title) {
    $Rows = @($Items | ForEach-Object {
        [pscustomobject]@{
            Action = $_.Action; RuleLevel = $_.Level; Rules = $_.Rules; Scenario = (@($_.Scenarios) -join ', '); File = $_.Display; Process = $_.Process
            Publisher = $_.Publisher; Issuer = $_.Issuer; OriginalFileName = $_.OriginalFileName; FileVersion = $_.FileVersion; Sha256Authenticode = $_.Sha256
            Events = $_.Events; FirstSeen = $(if ($_.FirstSeen) { ([datetime]$_.FirstSeen).ToString('o') }); LastSeen = $(if ($_.LastSeen) { ([datetime]$_.LastSeen).ToString('o') })
            Flags = (@($_.Flags) -join '; '); DenyRule = $_.DenyRule; Note = $_.Note
        }
    })
    $Csv = Join-Path $Folder 'harvest-evidence.csv'; $Md = Join-Path $Folder 'harvest-evidence.md'
    $Rows | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding UTF8
    $Sb = New-Object System.Text.StringBuilder
    [void]$Sb.AppendLine("# $Title"); [void]$Sb.AppendLine('')
    [void]$Sb.AppendLine('| # | Action | Rule | Scenario | Signer | Flags | File | SHA-256 (Authenticode) |')
    [void]$Sb.AppendLine('|---:|---|---|---|---|---|---|---|')
    # A '|' inside a cell would break the Markdown table, so it becomes '/'; the .md file is UTF-8 without a BOM
    $I = 0
    foreach ($Row in $Rows) {
        $I++
        $Cells = @($I, $Row.Action, "$($Row.RuleLevel)", $Row.Scenario, $(if ($Row.Publisher) { $Row.Publisher } else { '*unsigned*' }), $Row.Flags, ('`' + $Row.File + '`'), ('`' + $Row.Sha256Authenticode + '`')) | ForEach-Object { "$_" -replace '\|', '/' }
        [void]$Sb.AppendLine('| ' + ($Cells -join ' | ') + ' |')
    }
    [IO.File]::WriteAllText($Md, $Sb.ToString(), (New-Object Text.UTF8Encoding($false)))
    return [pscustomobject]@{ Csv = $Csv; Md = $Md }
}

# Writes a harvest record: <HarvestRoot>\<stamp>\harvest.json and, with -Latest (a finished run that was not -ReportOnly), <HarvestRoot>\latest.json
# ($Folder = the run's <HarvestRoot>\<stamp>; -Latest = finished run). UTF-8 without a BOM.
function Save-WdacHarvestRecord($Record, [string]$Folder, [string]$HarvestRoot, [switch]$Latest) {
    $Json = [pscustomobject]$Record | ConvertTo-Json -Depth 6
    [IO.File]::WriteAllText((Join-Path $Folder 'harvest.json'), $Json, (New-Object Text.UTF8Encoding($false)))
    if ($Latest) { [IO.File]::WriteAllText((Join-Path $HarvestRoot 'latest.json'), $Json, (New-Object Text.UTF8Encoding($false))) }
}

# Keeps a copy of a file this harvest is about to replace: <HarvestDir>\backup\<name>. Returns that path, or '' when the
# file does not exist yet.
function Backup-WdacFile([string]$Path, [string]$HarvestDir) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $Dir = Join-Path $HarvestDir 'backup'
    New-Item -Path $Dir -ItemType Directory -Force | Out-Null
    $Dest = Join-Path $Dir (Split-Path -Leaf $Path)
    Copy-Item -LiteralPath $Path -Destination $Dest -Force -ErrorAction Stop
    return $Dest
}

# Shared harvest decision; the GPO and standalone entry points gather their own activation and window evidence.
#   $C: Results, Records (3076 + 3089 in the window), MsiRecords, DeviceMap, PolicyGuid, AuditVersion, AuditLabel, AuditGpoName,
#       AuditXml (the published Audit package's own XML), BaseXml (merge base; normally = AuditXml), Window (ordered hashtable),
#       Level, Fallback, ExcludedAppPattern, ReportOnly, NoConfirm, SourceDir, HarvestRoot, HarvestDir, WorkerPath, Stamp, Prefix
#   Standalone also supplies PolicyHash and sets Standalone to require exact event/file identity and review the built rules.
# Results: Clean (no file left to allow and none a deny rule blocks - writes Base-Enforce.xml from the screened Audit policy,
# unless -ReportOnly), RulesBuilt (writes Base-Audit-Merged.xml = Audit policy + new rules, to publish as the next Audit
# version), Gaps (-ReportOnly with files left to allow, or only files a deny rule blocks). Returns the record it saved.
# Throws 'STOP: ...' when the answer is N, the worker fails or a gate fails; SourceDir is only written after its gate passes.
function Invoke-WdacHarvest([hashtable]$C) {
    $R = $C.Results
    # The GUID in lower case without braces, the form ConvertFrom-WdacCiEvents gives the events
    $Guid = "$($C.PolicyGuid)".Trim().Trim('{}').ToLowerInvariant()
    $Work = Join-Path $C.HarvestDir 'work'
    New-Item -Path $Work -ItemType Directory -Force | Out-Null
    # The record saved as harvest.json (and latest.json): who and where, inputs, counts, and the outputs with their SHA-256
    $Rec = [ordered]@{
        Stamp = $C.Stamp; Computer = $env:COMPUTERNAME; RanBy = [Security.Principal.WindowsIdentity]::GetCurrent().Name; PowerShell = "$($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition)"
        Result = ''; ReportOnly = [bool]$C.ReportOnly; PolicyGuid = "{$($Guid.ToUpperInvariant())}"
        AuditPackage = [ordered]@{ Gpo = $C.AuditGpoName; Version = "$($C.AuditVersion)"; PolicyIdLabel = $C.AuditLabel; PolicyXml = $C.AuditXml; PolicyHash = $C.PolicyHash }
        Window = $C.Window; BaseXml = $C.BaseXml; BaseXmlSha256 = $(if ($C.BaseXml) { (Get-FileHash -LiteralPath $C.BaseXml -Algorithm SHA256).Hash })
        Level = $C.Level; Fallback = @($C.Fallback); ExcludedAppPattern = $C.ExcludedAppPattern
        Events = $null; Files = $null; MsiAndScript = $null; Outputs = [ordered]@{}
    }

    # ------------------------------------------------------------ events of THIS Audit package only
    $All = ConvertFrom-WdacCiEvents $C.Records $C.DeviceMap
    # GUID AND PolicyID label: events of an earlier Audit version of the same GUID, or of other policies, do not count
    if ($C.Standalone) {
        $Unattributed = @($All | Where-Object {
            -not $_.PolicyGuid -or
            (($_.PolicyGuid -eq $Guid -or $_.PolicyHash -eq $C.PolicyHash) -and
                ($_.PolicyGuid -ne $Guid -or $_.PolicyId -ne $C.AuditLabel -or $_.PolicyHash -ne $C.PolicyHash))
        })
        if ($Unattributed.Count) { throw "STOP: $($Unattributed.Count) audit event(s) cannot be attributed to the active policy revision. Reboot and repeat the application tests." }
    }
    $Mine = @($All | Where-Object { $_.PolicyGuid -eq $Guid -and $_.PolicyId -eq $C.AuditLabel })
    if ($C.Standalone -and @($Mine | Where-Object { $_.ScenarioId -notin '0', '1' -or -not $_.File }).Count) {
        throw 'STOP: at least one Audit event is missing its file or signing scenario; screening cannot be completed.'
    }
    $Others = @($All | Where-Object { -not ($_.PolicyGuid -eq $Guid -and $_.PolicyId -eq $C.AuditLabel) } | Group-Object { "$($_.PolicyName) $($_.PolicyId)" } | ForEach-Object { "$($_.Name) x$($_.Count)" })
    $Joined = @($Mine | Where-Object { @($_.Signers).Count -gt 0 }).Count
    Add-WdacResult $R 'OK' 'Audit events' "$($All.Count) x 3076 in the window; $($Mine.Count) raised by $($C.AuditLabel), $Joined of them have a signer (3089 joined by ActivityID)"
    if ($Others.Count) { Add-WdacResult $R 'OK' 'Other policies (ignored)' ($Others -join '; ') }
    $Rec.Events = [ordered]@{ InWindow3076 = $All.Count; Matched3076 = $Mine.Count; Signed = $Joined; OtherPolicies = $Others }
    # MSI / script and packaged-app events: counted and listed, no rules
    $Msi = ConvertFrom-WdacMsiEvents $C.MsiRecords $Guid
    $Rec.MsiAndScript = [ordered]@{ Msi8028 = @($Msi | Where-Object { $_.Id -eq 8028 }).Count; Packaged8039 = @($Msi | Where-Object { $_.Id -eq 8039 }).Count }
    if ($Msi.Count) { Add-WdacResult $R 'WARN' 'MSI, script and packaged-app events' "$($Rec.MsiAndScript.Msi8028) x 8028 (MSI / script) and $($Rec.MsiAndScript.Packaged8039) x 8039 (packaged app) for this policy in AppLocker/MSI and Script - this step builds no rules for them; review: $((@($Msi | ForEach-Object { ConvertTo-WdacPortablePath $_.File } | Select-Object -Unique -First 10)) -join '; ')" }
    else { Add-WdacResult $R 'OK' 'MSI, script and packaged-app events' 'none for this policy in AppLocker/MSI and Script' }

    # ------------------------------------------------------------ de-conflict and plan
    $Plan = Get-WdacHarvestPlan $Mine (Get-WdacDenyIndex $C.BaseXml) $C.ExcludedAppPattern -MatchAuditedFile:([bool]$C.Standalone)
    $Build = @($Plan | Where-Object { $_.Action -in 'FromFile', 'FromEvent' })
    $Denied = @($Plan | Where-Object { $_.Action -eq 'Denied' })
    $Excluded = @($Plan | Where-Object { $_.Action -eq 'Excluded' })
    $Rec.Files = [ordered]@{ Total = $Plan.Count; FromFile = @($Plan | Where-Object { $_.Action -eq 'FromFile' }).Count; FromEvent = @($Plan | Where-Object { $_.Action -eq 'FromEvent' }).Count; Denied = $Denied.Count; Excluded = $Excluded.Count; RulesAdded = 0 }
    Add-WdacResult $R 'OK' 'Files (de-conflicted)' "$($Plan.Count) file(s) from $($Mine.Count) event(s): $($Rec.Files.FromFile) rule(s) from the file on disk, $($Rec.Files.FromEvent) hash rule(s) from the event (file gone), $($Denied.Count) blocked by a deny rule, $($Excluded.Count) excluded"
    foreach ($It in $Denied) { Add-WdacResult $R 'WARN' 'Blocked by a deny rule' "$($It.Display) - $($It.DenyRule). An allow rule cannot override it: it stays BLOCKED under Enforce. Keep it blocked (add it to -ExcludedAppPattern), or change the base policy." }
    foreach ($It in $Excluded) { Add-WdacResult $R 'OK' 'Excluded' "$($It.Display) (matches -ExcludedAppPattern) - no rule; it stays blocked under Enforce" }

    # Clean: nothing to allow and nothing denied (also with -ReportOnly). Else Gaps with -ReportOnly or when only denied
    # files remain, else RulesBuilt.
    $Outcome = if ($Build.Count -eq 0 -and $Denied.Count -eq 0 -and (-not $C.Standalone -or $Msi.Count -eq 0)) { 'Clean' } elseif ($C.ReportOnly -or $Build.Count -eq 0) { 'Gaps' } else { 'RulesBuilt' }
    if ($Outcome -eq 'RulesBuilt') {
        # ------------------------------------------------------------ review, then build in the work folder
        Write-Host ''
        Write-Host "Proposed rules ($($Build.Count) file(s)) - full list: $(Join-Path $C.HarvestDir 'harvest-evidence.md')" -ForegroundColor Cyan
        $Build | Select-Object @{ n = 'From'; e = { if ($_.Action -eq 'FromFile') { 'file' } else { 'event' } } }, @{ n = 'Scenario'; e = { @($_.Scenarios) -join ',' } }, @{ n = 'Signer'; e = { if ($_.Publisher) { $_.Publisher } else { '(unsigned)' } } }, @{ n = 'Flags'; e = { @($_.Flags) -join '; ' } }, @{ n = 'File'; e = { $_.Display } } |
            Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
        [void](Write-WdacHarvestEvidence $Plan $C.HarvestDir "Harvest $($C.Stamp) - proposed (not yet built)")
        $Target = Join-Path $C.SourceDir 'Base-Audit-Merged.xml'
        # Ask before anything is built; N or a non-interactive session without -NoConfirm throws STOP here
        if (-not $C.Standalone) {
            Confirm-WdacChange -NoConfirm:$C.NoConfirm -Action "write $Target - $($Build.Count) file(s) allowed by new rules ($($C.Level), fallback $(@($C.Fallback) -join ', ')), merged into the Audit v$($C.AuditVersion) policy" -Detail @(
            "Merge base: $($C.BaseXml)",
            'Nothing is deployed. Next: 1_GPO_build_packages.ps1 -Mode Audit, 2_GPO_create_gpos.ps1 -Mode Audit, 4_GPO_validate_gpos.ps1 - then reboot, run every app and run this step again.',
            "Review every file above (or $(Join-Path $C.HarvestDir 'harvest-evidence.md')): each one will be ALLOWED once enforced."
            )
        }
        $FromFile = @($Build | Where-Object { $_.Action -eq 'FromFile' })
        $Merged = Join-Path $Work 'merged.xml'
        $EventsXml = ''
        # Files on disk: ConfigCI rules from the 5.1 worker, merged into the base (base FIRST). A file the worker could not
        # use falls back to hash rules from its event.
        if ($FromFile.Count) {
            $W = Invoke-WdacRuleWorker $C.WorkerPath $Work $C.BaseXml $C.Level @($C.Fallback) $FromFile
            foreach ($F in @($W.Files)) {
                $It = $FromFile | Where-Object { $_.Key -eq $F.Key } | Select-Object -First 1
                if (-not $It) { continue }
                if ($F.Ok -and [int]$F.Rules -gt 0) { $It.Level = "$($F.Level)"; $It.Rules = [int]$F.Rules; if ($F.Warnings) { $It.Note = "ConfigCI: $($F.Warnings)" } }
                else { $It.Action = 'FromEvent'; $It.Note = "no rule from the file ($($F.Error)$($F.Warnings)) - hash rules from the event instead" }
            }
            if ($W.EventsXml -and (Test-Path -LiteralPath $W.EventsXml)) { $EventsXml = $W.EventsXml }
            # No merged XML (no file gave a rule): start from a copy of the base
            if (-not ($W.MergedXml -and (Test-Path -LiteralPath $W.MergedXml))) { Copy-Item -LiteralPath $C.BaseXml -Destination $Merged -Force }
        }
        else { Copy-Item -LiteralPath $C.BaseXml -Destination $Merged -Force }
        # Files not on disk (and fallbacks): hash rules from the event data, added to the merged XML in memory
        $Doc = New-Object System.Xml.XmlDocument; $Doc.Load($Merged)
        $FromEvent = @($Build | Where-Object { $_.Action -eq 'FromEvent' })
        $Added = Add-WdacEventHashRules $Doc $FromEvent
        foreach ($It in $FromEvent) {
            $It.Level = 'Hash (event)'
            $It.Rules = [int]$Added[$It.Key]
            if ($C.Standalone -and ($It.MissingEventHash -or -not $It.Rules)) {
                $It.Action = 'Unresolved'
                $It.Note = 'Missing a usable Authenticode hash for an audited file, or the hash is already covered but still audits.'
            }
            elseif (-not $It.Rules -and -not $It.Note) { $It.Note = 'already allowed by a hash rule in this scenario' }
        }
        $Out = Join-Path $Work 'Base-Audit-Merged.xml'
        Complete-WdacMergedPolicy $Doc $C.BaseXml $Out
        # Name <prefix>-Audit and ID label HARVEST-<stamp>; the policy GUID is not changed
        Set-CIPolicyIdInfo -FilePath $Out -PolicyName "$($C.Prefix)-Audit" -PolicyId "HARVEST-$($C.Stamp)" -ErrorAction Stop | Out-Null
        $Empty = @($Build | Where-Object { $_.Rules -eq 0 -and $_.Note -notlike 'already allowed*' })
        foreach ($It in $Empty) { Add-WdacResult $R 'WARN' 'No rule built' "$($It.Display): $($It.Note)" }
        # Proof that no new ConfigCI rule names an excluded app: the rules XML must not match -ExcludedAppPattern
        if ($C.ExcludedAppPattern -and $EventsXml) {
            $Hit = [IO.File]::ReadAllText($EventsXml) -match $C.ExcludedAppPattern
            Add-WdacResult $R $(if ($Hit) { 'FAIL' } else { 'OK' }) 'Excluded app absent' $(if ($Hit) { "the new rules match -ExcludedAppPattern '$($C.ExcludedAppPattern)'" } else { "no new rule matches '$($C.ExcludedAppPattern)'" })
        }
        $PublisherSigners = @()
        if ($C.Standalone -and $EventsXml) {
            $EventDoc = New-Object System.Xml.XmlDocument; $EventDoc.Load($EventsXml)
            $Ns = New-Object System.Xml.XmlNamespaceManager $EventDoc.NameTable; $Ns.AddNamespace('s', $WdacSiNs)
            $PublisherSigners = @($EventDoc.SelectNodes('/s:SiPolicy/s:Signers/s:Signer[not(s:FileAttribRef)]', $Ns))
            if ($PublisherSigners.Count -and ($C.Fallback -notcontains 'Publisher' -or
                @($PublisherSigners | Where-Object { -not $_.CertPublisher.Value -or -not $_.CertRoot.Value }).Count)) {
                Add-WdacResult $R 'FAIL' 'Signer scope' 'ConfigCI produced an unapproved or unsupported signer-only rule.'
            }
        }
        $Rec.Files.RulesAdded = (@($Build | ForEach-Object { [int]$_.Rules }) | Measure-Object -Sum).Sum
        foreach ($It in $Build) { Add-WdacResult $R $(if (@($It.Flags | Where-Object { $_ -in 'unsigned', 'not on disk', 'temporary or download folder', 'changed since the event' }).Count) { 'WARN' } else { 'OK' }) "Rule: $($It.Level)" "$($It.Display) [$(@($It.Scenarios) -join ',')] $(if ($It.Publisher) { $It.Publisher } else { 'unsigned' })$(if (@($It.Flags).Count) { ' - ' + (@($It.Flags) -join '; ') })$(if ($It.Note) { ' - ' + $It.Note })" }
        $Ev = Write-WdacHarvestEvidence $Plan $C.HarvestDir "Harvest $($C.Stamp) - Audit v$($C.AuditVersion) ($($C.AuditLabel))"
        $Rec.Outputs.EvidenceCsv = $Ev.Csv; $Rec.Outputs.EvidenceMd = $Ev.Md
        # Gate: a FAIL from the checks, or any FAIL row earlier in this run, stops before the Source folder is touched
        if (-not (Test-WdacHarvestOutput $R $Out $C.BaseXml $Guid 'Audit' $Work -Standalone:([bool]$C.Standalone)) -or @($R | Where-Object { $_.Status -eq 'FAIL' }).Count) { throw 'STOP: the merged policy failed the checks above. Nothing was written to the Source folder.' }
        if ($C.Standalone) {
            $Unresolved = @($Build | Where-Object { $_.Action -eq 'Unresolved' -or $_.Rules -le 0 })
            if ($Unresolved.Count) {
                foreach ($It in $Unresolved) { Add-WdacResult $R 'WARN' 'Unresolved' "$($It.Display): $($It.Note)" }
                $Outcome = 'Gaps'
            }
            else {
                $Build | Select-Object Display, Level, Publisher, Issuer, Note | Format-Table -Wrap | Out-String -Width 220 | Write-Host
                foreach ($Signer in $PublisherSigners) {
                    Write-Warning "Broad Publisher rule: $($Signer.CertPublisher.Value), issuing certificate TBS $($Signer.CertRoot.Value)"
                }
                Confirm-WdacChange -NoConfirm:$C.NoConfirm -Action "stage $Target with the reviewed rules above" -Detail @(
                    "Review the evidence, including any Publisher rule (it trusts more than the observed file): $($Ev.Md)",
                    $(if ($PublisherSigners.Count) { "Exact signer rules: $EventsXml" }),
                    'Nothing is deployed. Deploy the next Audit version separately, reboot, and screen again.'
                )
            }
        }
        if ($Outcome -eq 'RulesBuilt') {
            $Bak = Backup-WdacFile $Target $C.HarvestDir
            Copy-Item -LiteralPath $Out -Destination $Target -Force -ErrorAction Stop
            $Rec.Outputs.AuditMergedXml = $Target; $Rec.Outputs.AuditMergedSha256 = (Get-FileHash -LiteralPath $Target -Algorithm SHA256).Hash
            Add-WdacResult $R 'OK' 'Written' "$Target (SHA-256 $($Rec.Outputs.AuditMergedSha256)) - $($Rec.Files.RulesAdded) rule(s) for $($Build.Count) file(s)$(if ($Bak) { "; previous copy kept as $Bak" })"
        }
    }
    else {
        # Clean or Gaps: evidence only, plus a 'Would allow' row per file a rule would be built for
        $Ev = Write-WdacHarvestEvidence $Plan $C.HarvestDir "Harvest $($C.Stamp) - Audit v$($C.AuditVersion) ($($C.AuditLabel))"
        $Rec.Outputs.EvidenceCsv = $Ev.Csv; $Rec.Outputs.EvidenceMd = $Ev.Md
        foreach ($It in $Build) { Add-WdacResult $R 'WARN' 'Would allow' "$($It.Display) [$(@($It.Scenarios) -join ',')] $(if ($It.Publisher) { $It.Publisher } else { 'unsigned' })$(if (@($It.Flags).Count) { ' - ' + (@($It.Flags) -join '; ') })" }
    }

    if ($Outcome -eq 'Clean' -and -not $C.ReportOnly) {
        # ------------------------------------------------------------ screened clean: Base-Enforce.xml = this Audit policy, Audit Mode OFF
        if (-not $C.AuditXml) { throw "STOP: the screening is clean, but the XML behind the published Audit v$($C.AuditVersion) package is not on this device, so Base-Enforce.xml cannot be built from it. Run this step on the reference device that built the package. Nothing was written." }
        $Target = Join-Path $C.SourceDir 'Base-Enforce.xml'
        Confirm-WdacChange -NoConfirm:$C.NoConfirm -Action "write $Target - the screened Audit v$($C.AuditVersion) policy with Audit Mode OFF" -Detail @(
            "No 3076 event of $($C.AuditLabel) is left to allow in the window ($($C.Window.Start)).",
            $(if ($C.Standalone) { 'Nothing is deployed. Use -Mode Enforce to review and deploy.' } else { 'Nothing is deployed. Next: 1_GPO_build_packages.ps1 -Mode Enforce, 2_GPO_create_gpos.ps1 -Mode Enforce, 4_GPO_validate_gpos.ps1, 3_GPO_set_mode.ps1 -Mode Enforce.' })
        )
        # Option 3 (Enabled:Audit Mode) removed; name <prefix>-Enforce and ID label SCREENED-AUDIT-<version>
        $Out = Join-Path $Work 'Base-Enforce.xml'
        Copy-Item -LiteralPath $C.AuditXml -Destination $Out -Force -ErrorAction Stop
        Set-RuleOption -FilePath $Out -Option 3 -Delete -ErrorAction Stop
        Set-CIPolicyIdInfo -FilePath $Out -PolicyName "$($C.Prefix)-Enforce" -PolicyId "SCREENED-AUDIT-$($C.AuditVersion)" -ErrorAction Stop | Out-Null
        # Gate against the Audit XML itself: the same rules and options, Audit Mode OFF
        if (-not (Test-WdacHarvestOutput $R $Out $C.AuditXml $Guid 'Enforce' $Work -Standalone:([bool]$C.Standalone))) { throw 'STOP: the enforce policy failed the checks above. Nothing was written to the Source folder.' }
        $Bak = Backup-WdacFile $Target $C.HarvestDir
        Copy-Item -LiteralPath $Out -Destination $Target -Force -ErrorAction Stop
        $Rec.Outputs.EnforceXml = $Target; $Rec.Outputs.EnforceSha256 = (Get-FileHash -LiteralPath $Target -Algorithm SHA256).Hash
        Add-WdacResult $R 'OK' 'Written' "$Target (SHA-256 $($Rec.Outputs.EnforceSha256)) - the Audit v$($C.AuditVersion) rules, Audit Mode OFF$(if ($Bak) { "; previous copy kept as $Bak" })"
    }

    # A run that gets here finished: harvest.json, and latest.json unless it was a -ReportOnly preview (step 1 reads
    # latest.json for Audit before Enforce, and a preview writes no policy file, so it must never count as the screening)
    $Rec.Result = $Outcome
    Save-WdacHarvestRecord $Rec $C.HarvestDir $C.HarvestRoot -Latest:(-not $C.ReportOnly)
    Add-WdacResult $R $(if ($Outcome -eq 'Gaps') { 'WARN' } else { 'OK' }) 'Result' $(switch ($Outcome) {
        'Clean' { "CLEAN: Audit v$($C.AuditVersion) logged nothing left to allow$(if ($C.ReportOnly) { ' (-ReportOnly: Base-Enforce.xml not written)' }). Record: $(Join-Path $C.HarvestDir 'harvest.json')" }
        'RulesBuilt' { "RULES BUILT for $($Build.Count) file(s). Publish them as the next Audit version and screen again. Record: $(Join-Path $C.HarvestDir 'harvest.json')" }
        'Gaps' { "GAPS: $($Build.Count) file(s) to allow, $($Denied.Count) blocked by a deny rule, $($Msi.Count) MSI/script/packaged-app events$(if ($C.ReportOnly) { ' (-ReportOnly: nothing written)' }). Record: $(Join-Path $C.HarvestDir 'harvest.json')" }
    })
    return $Rec
}
