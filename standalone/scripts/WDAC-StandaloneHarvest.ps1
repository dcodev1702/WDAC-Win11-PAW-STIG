function Get-WdacLocalActiveAudit([string]$CiTool, [string]$Guid) {
    $Json = & $CiTool --list-policies -json
    if ($LASTEXITCODE -ne 0) { throw "STOP: CiTool could not list active policies (exit $LASTEXITCODE)." }
    $Id = $Guid.Trim('{}')
    $Found = @(($Json | ConvertFrom-Json).Policies | Where-Object {
        "$($_.PolicyID)".Trim('{}') -ieq $Id -and "$($_.BasePolicyID)".Trim('{}') -ieq $Id -and
        $_.IsAuthorized -and $_.IsOnDisk -and $_.IsEnforced -and -not $_.IsSystemPolicy
    })
    if ($Found.Count -ne 1) {
        throw "STOP: no unique active standalone Audit base policy for $Guid. Deploy the Audit baseline first."
    }
    if ($Found[0].PolicyOptions -notcontains 'Enabled:Audit Mode') {
        throw "STOP: $($Found[0].FriendlyName) v$($Found[0].VersionString) is active without Audit Mode. It cannot be harvested."
    }
    return $Found[0]
}

function Get-WdacLocalAuditSource([string]$CiTool, [string]$Guid, [string]$Compiled, [string]$ActiveFolder, [string]$Work) {
    $Active = Get-WdacLocalActiveAudit $CiTool $Guid
    if ($Active.FriendlyName -notin 'PAW-WDAC-Audit-Baseline', 'PAW-WDAC-Audit-Merged') {
        throw "STOP: $Guid is not running a standalone Audit revision."
    }
    $Version = [version]$Active.VersionString
    $Archive = Join-Path $Compiled "$($Active.FriendlyName)_v$Version"
    $ArchiveCip = Get-Item -LiteralPath "$Archive.cip" -ErrorAction Stop
    $ActiveCip = Join-Path $ActiveFolder "$Guid.cip"
    $Hash = (Get-FileHash -LiteralPath $ActiveCip -Algorithm SHA256).Hash
    if ((Get-FileHash -LiteralPath $ArchiveCip.FullName -Algorithm SHA256).Hash -ne $Hash) {
        throw 'STOP: the archived Audit binary differs from the active policy.'
    }

    $Xml = Join-Path $Work 'active-audit.xml'
    Copy-Item -LiteralPath "$Archive.xml" -Destination $Xml
    $Doc = New-Object System.Xml.XmlDocument; $Doc.Load($Xml)
    $Policy = $Doc.SiPolicy
    $Labels = @($Policy.Settings.Setting | Where-Object { $_.Provider -eq 'PolicyInfo' -and $_.Key -eq 'Information' -and $_.ValueName -eq 'Id' })
    if ($Policy.PolicyType -ne 'Base Policy' -or $Policy.PolicyID -ine $Guid -or $Policy.BasePolicyID -ine $Guid -or
        [version]$Policy.VersionEx -ne $Version -or $Policy.Rules.Rule.Option -notcontains 'Enabled:Audit Mode' -or
        $Labels.Count -ne 1 -or -not $Labels[0].Value.String) {
        throw 'STOP: the archived Audit XML does not describe the active base policy.'
    }
    if ($Policy.Rules.Rule.Option -contains 'Disabled:Runtime FilePath Rule Protection') {
        throw 'STOP: the active Audit revision still includes option 18. Deploy and reboot into a new Audit revision without option 18 before harvesting. Use a copy of the archived XML to keep the current rules.'
    }
    $Probe = Join-Path $Work 'active-audit.cip'
    ConvertFrom-CIPolicy -XmlFilePath $Xml -BinaryFilePath $Probe -ErrorAction Stop | Out-Null
    if ((Get-FileHash -LiteralPath $Probe -Algorithm SHA256).Hash -ne $Hash) {
        throw 'STOP: the archived Audit XML does not compile to the active binary. Restore the exact archive or redeploy Audit.'
    }
    return [pscustomobject]@{
        Guid = $Guid; Version = $Version; Label = "$($Labels[0].Value.String)"; Hash = $Hash; Xml = $Xml
        XmlHash = (Get-FileHash -LiteralPath $Xml -Algorithm SHA256).Hash
        ActiveCip = $ActiveCip; ArchivedUtc = $ArchiveCip.LastWriteTimeUtc
    }
}

function Read-WdacLocalAuditEvents([hashtable]$Filter) {
    try { Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            throw "STOP: could not read the $($Filter.LogName) log: $($_.Exception.Message)"
        }
    }
}

function Get-WdacLocalAuditWindow($Audit) {
    $Boot = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime()
    if ($Boot -le $Audit.ArchivedUtc) { throw 'STOP: reboot under this Audit version, then exercise the required applications.' }
    # CI startup events can precede Win32_OperatingSystem's boot timestamp by a few seconds.
    $Start = $Boot.AddSeconds(-30)
    if ($Audit.ArchivedUtc -gt $Start) { $Start = $Audit.ArchivedUtc }
    $End = [datetime]::UtcNow
    $Log = Get-WinEvent -ListLog $WdacCiLog -ErrorAction Stop
    if (-not $Log.IsEnabled) { throw 'STOP: the CodeIntegrity Operational log is disabled.' }
    $Oldest = Get-WinEvent -LogName $WdacCiLog -Oldest -MaxEvents 1 -ErrorAction Stop
    if ($Oldest.TimeCreated.ToUniversalTime() -gt $Start) {
        throw 'STOP: the CodeIntegrity log does not cover the full boot window. Check log retention, reboot, and repeat the tests.'
    }

    $Activation = $null
    foreach ($Event in @(Read-WdacLocalAuditEvents @{ LogName = $WdacCiLog; Id = 3099; StartTime = $Start; EndTime = $End })) {
        $Data = Get-WdacEventData $Event
        if ($Data['PolicyGUID'] -ieq $Audit.Guid) { $Activation = $Data; break }
    }
    if (-not $Activation -or $Activation['PolicyHash'] -ne $Audit.Hash -or $Activation['PolicyIdBuffer'] -ne $Audit.Label -or
        $Activation['Status'] -notmatch '^(0x)?0+$') {
        throw 'STOP: no successful activation of the exact Audit revision was verified in this boot window.'
    }
    $Records = @(Read-WdacLocalAuditEvents @{ LogName = $WdacCiLog; Id = 3076, 3089; StartTime = $Start; EndTime = $End })
    if (-not (Get-WinEvent -ListLog $WdacMsiLog -ErrorAction Stop).IsEnabled) { throw 'STOP: the AppLocker MSI and Script log is disabled.' }
    $Msi = @(Read-WdacLocalAuditEvents @{ LogName = $WdacMsiLog; Id = 8028, 8039; StartTime = $Start; EndTime = $End })
    $After = Get-WinEvent -LogName $WdacCiLog -Oldest -MaxEvents 1 -ErrorAction Stop
    if ($After.TimeCreated.ToUniversalTime() -gt $Start -or
        (Get-FileHash -LiteralPath $Audit.ActiveCip -Algorithm SHA256).Hash -ne $Audit.Hash) {
        throw 'STOP: log coverage or the active Audit policy changed during screening. Run the tests again.'
    }
    return @{
        Start = $Start.ToString('o'); End = $End.ToString('o'); Boot = $Boot.ToString('o')
        Records = $Records; MsiRecords = $Msi
    }
}

function Assert-WdacLocalHarvestRecord($Record, $Audit, $Window, [string]$Candidate, [string]$Mode) {
    $AuditMode = $Mode -eq 'DeployAudit'
    $Wanted = if ($AuditMode) { 'RulesBuilt' } else { 'Clean' }
    $SavedHash = if ($AuditMode) { $Record.Outputs.AuditMergedSha256 } else { $Record.Outputs.EnforceSha256 }
    if ($Record.ReportOnly -or $Record.Result -ne $Wanted -or $Record.PolicyGuid -ine $Audit.Guid -or
        "$($Record.AuditPackage.Version)" -ne "$($Audit.Version)" -or $Record.AuditPackage.PolicyHash -ne $Audit.Hash -or
        $Record.AuditPackage.PolicyIdLabel -ne $Audit.Label -or $Record.BaseXmlSha256 -ne $Audit.XmlHash -or
        -not $Record.Window.Boot -or ([datetime]$Record.Window.Boot).ToUniversalTime() -ne ([datetime]$Window.Boot).ToUniversalTime()) {
        throw "STOP: $Mode needs a $Wanted harvest from the current boot and exact active Audit revision. Run Harvest again."
    }
    if (-not $SavedHash -or -not (Test-Path -LiteralPath $Candidate -PathType Leaf) -or
        (Get-FileHash -LiteralPath $Candidate -Algorithm SHA256).Hash -ne $SavedHash) {
        throw "STOP: the candidate $Candidate is missing or differs from the recorded harvest output. Run Harvest again."
    }
}

function New-WdacLocalDeploymentCandidate($Audit, [string]$Xml, [string]$Mode, [string]$Version, [string]$Work, $Results) {
    $IsAudit = $Mode -eq 'DeployAudit'
    $Name = if ($IsAudit) { 'PAW-WDAC-Audit-Merged' } else { 'PAW-WDAC-Enforced' }
    $Label = if ($IsAudit) { "PAW-AUDIT-MERGED-$Version" } else { "PAW-ENFORCED-$Version" }
    Set-CIPolicyIdInfo -FilePath $Xml -PolicyName $Name -PolicyId $Label -ErrorAction Stop | Out-Null
    Set-CIPolicyVersion -FilePath $Xml -Version $Version -ErrorAction Stop | Out-Null
    $Expected = if ($IsAudit) { 'Audit' } else { 'Enforce' }
    return [pscustomobject]@{
        Name = $Name; Label = $Label
        Valid = (Test-WdacHarvestOutput $Results $Xml $Audit.Xml $Audit.Guid $Expected $Work -Standalone)
        Cip = (Join-Path $Work "$([IO.Path]::GetFileNameWithoutExtension($Xml))-compile-test.cip")
    }
}
