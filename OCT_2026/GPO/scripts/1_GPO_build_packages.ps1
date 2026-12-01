# Step 1 - run on the WDAC REFERENCE device (elevated, Windows PowerShell 5.1 or PowerShell 7). Builds ONE GPO payload per run:
#   .\1_GPO_build_packages.ps1 -Mode Audit     # from <WdacRoot>\Source\Base-Audit-Merged.xml when 5_1 built it (its SHA-256 is in a
#                                              # harvest record), else from the kit's Base-Audit.xml. Audit Mode ON.
#   .\1_GPO_build_packages.ps1 -Mode Enforce   # from <WdacRoot>\Source\Base-Enforce.xml (written by 5_1 after a CLEAN screening).
#                                              # Audit Mode OFF.
#   -AuditXml / -EnforceXml <file> pick another source; -Version a.b.c.d another version (above every known one).
# Enforce needs a screened Audit policy. Before it builds, step 1 checks that
#   1. the Audit GPO publishes a package of the same policy GUID,
#   2. 5_1_GPO_harvest_audit_events.ps1 found that Audit version CLEAN (Harvest\latest.json), and
#   3. the Enforce source holds exactly the rules of that Audit package (compared by content).
# If any is missing it shows a yellow warning and asks Y/N (-NoConfirm for automation; a non-interactive session stops).
# Versions are YYYY.MM.DD.N (today, local date), always above every version already known for the policy (WDAC-Version.ps1),
# including both published GPO packages, so each new build replaces the active policy in place.
# Output: Packages\<stamp>\<Mode>\ = {PolicyGUID}.cip + manifest.json + Deploy-WDACPolicy.ps1; Packages\<stamp>\xml\ keeps the exact
# XML behind the .cip (never published); Packages\latest-<Mode>.txt points to the folder for 2_GPO_create_gpos.ps1.
# Portability gate: the payload can serve any OU and domain (enclave), so a rule that names a user profile stops the build.
# Nothing is deployed and no GPO is touched.
param(
    [Parameter(Mandatory)][ValidateSet('Audit', 'Enforce')][string]$Mode,
    [string]$AuditXml,
    [string]$EnforceXml,
    [ValidatePattern('^\d{1,5}\.\d{1,5}\.\d{1,5}\.\d{1,5}$')][string]$Version,
    # Optional supplemental policy XMLs to ship UNCHANGED in the package (must supplement the same base policy)
    [string[]]$SupplementalXml = @(),
    # Skip the Y/N confirmation when Enforce is built without a screened Audit policy (automation); default: ask
    [switch]$NoConfirm
)

. "$PSScriptRoot\WDAC-GPO-Common.ps1"
$Cfg = Initialize-WdacGpo -ScriptName '1_GPO_build_packages'
$R = New-WdacResults
$Failed = 1
try {
    Import-WdacModule ConfigCI
    $GuidFile = Join-Path $Cfg.SourceDir 'PolicyGuid.txt'
    if (-not (Test-Path -LiteralPath $GuidFile)) { throw "STOP: $GuidFile not found. Copy the policy kit (Base-Audit.xml, PolicyGuid.txt, SHA256SUMS.txt) into $($Cfg.SourceDir) first. Nothing was built." }
    $Guid = (Get-Content -LiteralPath $GuidFile -Raw).Trim()
    if ($Guid -notmatch '^\{[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}$') { throw "STOP: $GuidFile does not hold a policy GUID ('$Guid'). Nothing was built." }

    # ---------------------------------------------------------------- source XML for this mode
    $Merged = Join-Path $Cfg.SourceDir 'Base-Audit-Merged.xml'
    if ($Mode -eq 'Audit') {
        if ($AuditXml) { $Src = $AuditXml; $Why = '-AuditXml' }
        else {
            $Src = Join-Path $Cfg.SourceDir 'Base-Audit.xml'; $Why = 'the kit baseline (no harvested rules yet)'
            if (Test-Path -LiteralPath $Merged) {
                $H = (Get-FileHash -LiteralPath $Merged -Algorithm SHA256).Hash
                $From = @(Get-WdacHarvestRecords $Cfg | Where-Object { $_.Outputs -and "$($_.Outputs.AuditMergedSha256)" -eq $H }) | Select-Object -First 1
                if ($From) { $Src = $Merged; $Why = "harvest $($From.Stamp) built it from Audit v$($From.AuditPackage.Version) events" }
                else { Add-WdacResult $R 'WARN' 'Base-Audit-Merged.xml' "$Merged exists but no harvest record on this device produced it (SHA-256 $H) - not used. Pass -AuditXml to build from it anyway." }
            }
        }
    }
    else { if ($EnforceXml) { $Src = $EnforceXml; $Why = '-EnforceXml' } else { $Src = Join-Path $Cfg.SourceDir 'Base-Enforce.xml'; $Why = 'written by 5_1_GPO_harvest_audit_events.ps1 after a clean screening' } }
    if (-not (Test-Path -LiteralPath $Src -PathType Leaf)) {
        $Hint = if ($Mode -eq 'Audit') { "Copy the kit's Base-Audit.xml into $($Cfg.SourceDir)." } else { 'Screen the published Audit package with 5_1_GPO_harvest_audit_events.ps1 until it reports CLEAN - that writes Base-Enforce.xml.' }
        throw "STOP: $Src not found. $Hint Nothing was built."
    }
    $Src = (Resolve-Path -LiteralPath $Src).ProviderPath
    $SrcDoc = New-Object System.Xml.XmlDocument
    try { $SrcDoc.Load($Src) } catch { throw "STOP: $Src is not a readable policy XML: $($_.Exception.Message). Nothing was built." }
    Add-WdacResult $R 'OK' 'Source' "$Mode from $Src ($Why) - v$($SrcDoc.SiPolicy.VersionEx), Audit Mode $(if (@($SrcDoc.SiPolicy.Rules.Rule.Option) -contains 'Enabled:Audit Mode') { 'ON' } else { 'OFF' }) in the source"
    if ($Mode -eq 'Audit' -and (Split-Path -Leaf $Src) -ieq 'Base-Audit.xml') { $K = Test-WdacKitHash $Src; Add-WdacResult $R $K.Status 'Kit baseline' $K.Detail }

    # ---------------------------------------------------------------- what the GPOs publish now
    $Pub = Get-WdacPublishedPackages $Cfg
    if ($Cfg.PublishedError) { Add-WdacResult $R 'WARN' 'Published packages' "could not read the GPOs: $($Cfg.PublishedError)" }
    else { Add-WdacResult $R 'OK' 'Published packages' ((@('Audit', 'Enforce') | ForEach-Object { if ($Pub[$_]) { "$_ v$($Pub[$_].Version) in '$($Pub[$_].Name)'" } else { "$_ (none published)" } }) -join '; ') }
    $PubAuditXml = ''
    if ($Pub['Audit'] -and $Pub['Audit'].Guid -ieq $Guid) { $X = Get-WdacPackageXml $Pub['Audit'].Manifest; $PubAuditXml = $X.Path; if (-not $PubAuditXml) { Add-WdacResult $R 'WARN' 'Published Audit XML' $X.Why } }

    if ($Mode -eq 'Audit' -and $PubAuditXml) {
        # A new Audit package normally ADDS rules (a harvest); one that drops rules of the published Audit is reported
        $Lost = Get-WdacMissingRules $PubAuditXml $Src
        Add-WdacResult $R $(if ($Lost.Count) { 'WARN' } else { 'OK' }) 'Rules of the published Audit' $(if ($Lost.Count) { "$($Lost.Count) rule(s) of the published Audit v$($Pub['Audit'].Version) are not in this source - devices will allow less than they did, e.g. $($Lost[0])" } else { "every rule of the published Audit v$($Pub['Audit'].Version) is kept" })
    }

    # ---------------------------------------------------------------- Enforce: is there a screened Audit policy behind it?
    $AuditCheck = [ordered]@{ PublishedAudit = ''; Screened = ''; SameRules = ''; Confirmed = $false; Problems = @() }
    if ($Mode -eq 'Enforce') {
        $Problems = New-Object System.Collections.Generic.List[string]
        if (-not $Pub['Audit']) { $Problems.Add("No Audit package is published in '$($Cfg.AuditGpoName)'$(if ($Cfg.PublishedError) { " (the GPOs could not be read: $($Cfg.PublishedError))" }): the rules were never run in Audit on the endpoints.") }
        elseif ($Pub['Audit'].Guid -ine $Guid) { $Problems.Add("The published Audit package is policy $($Pub['Audit'].Guid), not $Guid.") }
        else {
            $AuditCheck.PublishedAudit = "v$($Pub['Audit'].Version)"
            $H = Get-WdacLatestHarvest $Cfg
            if (-not $H) { $Problems.Add("Audit v$($Pub['Audit'].Version) was never screened: no harvest record in $($Cfg.HarvestRoot). Run 5_1_GPO_harvest_audit_events.ps1 until it reports CLEAN.") }
            elseif ("$($H.PolicyGuid)".Trim('{}') -ine $Guid.Trim('{}') -or "$($H.AuditPackage.Version)" -ne "$($Pub['Audit'].Version)") { $Problems.Add("The last harvest ($($H.Stamp)) screened Audit v$($H.AuditPackage.Version), not the published v$($Pub['Audit'].Version). Run 5_1_GPO_harvest_audit_events.ps1 again.") }
            elseif ($H.Result -ne 'Clean') { $Problems.Add("The last harvest ($($H.Stamp)) of Audit v$($Pub['Audit'].Version) was $($H.Result), not CLEAN: files are still left to allow. Publish its rules as the next Audit version and screen again.") }
            else { $AuditCheck.Screened = "harvest $($H.Stamp) CLEAN ($($H.Window.Since) since $($H.Window.Start))" }
            if ($PubAuditXml) {
                $Extra = Get-WdacMissingRules $Src $PubAuditXml; $Lost = Get-WdacMissingRules $PubAuditXml $Src
                if ($Extra.Count -or $Lost.Count) { $Problems.Add("$Src differs from the published Audit v$($Pub['Audit'].Version) rules: $($Extra.Count) rule(s) never ran in Audit, $($Lost.Count) rule(s) of the Audit package missing.") }
                else { $AuditCheck.SameRules = "identical to the published Audit v$($Pub['Audit'].Version)" }
            }
            else { $Problems.Add("The XML behind the published Audit v$($Pub['Audit'].Version) is not on this device, so the Enforce rules cannot be compared with it.") }
        }
        $AuditCheck.Problems = $Problems.ToArray()
        foreach ($P in $Problems) { Add-WdacResult $R 'WARN' 'Audit before Enforce' $P }
        if ($Problems.Count) {
            Confirm-WdacChange -NoConfirm:$NoConfirm -Action "build an ENFORCE package WITHOUT a screened Audit policy ($($Problems.Count) problem(s))" -Detail @(
                @($Problems.ToArray()) + @('An Audit policy is needed first: 1 -Mode Audit, 2 -Mode Audit, 3 -Mode Audit, then 5_1_GPO_harvest_audit_events.ps1 until CLEAN.', 'Once enforced, every file this policy does not allow is BLOCKED on every device in the OU.')
            )
            $AuditCheck.Confirmed = $true
            Add-WdacResult $R 'WARN' 'Audit before Enforce' 'built anyway - confirmed at the prompt (or -NoConfirm)'
        }
        else { Add-WdacResult $R 'OK' 'Audit before Enforce' "published Audit $($AuditCheck.PublishedAudit); $($AuditCheck.Screened); rules $($AuditCheck.SameRules)" }
    }

    # ---------------------------------------------------------------- version: YYYY.MM.DD.N (today), above everything known
    $Plan = Get-WdacPackageVersions $Cfg $Guid $Src 1
    if (-not $Version) { $Version = $Plan.Versions[0] }
    elseif ($Plan.Highest -ne '(none)' -and [version]$Version -le [version]$Plan.Highest) { throw "STOP: -Version $Version is not higher than v$($Plan.Highest), which is already known for $Guid - endpoints would ignore it. Use $($Plan.Versions[0]) or higher (or omit -Version). Nothing was built." }
    Add-WdacResult $R 'OK' 'Version' "$Mode v$Version - $($Plan.Basis); highest known v$($Plan.Highest) ($($Plan.Sources))"
    if ($Mode -eq 'Enforce' -and $Pub['Audit'] -and [version]$Version -le $Pub['Audit'].Version) { throw "STOP: Enforce v$Version would not be above the published Audit v$($Pub['Audit'].Version) - devices in Audit would ignore it. Nothing was built." }

    # ---------------------------------------------------------------- build the XML (Packages\<stamp>\xml keeps it; never published)
    $Pkg = Join-Path $Cfg.PackageRoot $Cfg.Stamp
    $Work = Join-Path $Pkg 'xml'
    $Out = Join-Path $Pkg $Mode
    New-Item -Path $Work, $Out -ItemType Directory -Force | Out-Null
    $Xml = Join-Path $Work "$($Cfg.PolicyNamePrefix)-${Mode}_v$Version.xml"
    $Label = "GPO-$($Mode.ToUpper())-$Version"
    Copy-Item -LiteralPath $Src -Destination (Join-Path $Work ("source_{0}_v{1}.xml" -f [IO.Path]::GetFileNameWithoutExtension($Src), $SrcDoc.SiPolicy.VersionEx)) -Force -ErrorAction Stop
    Copy-Item -LiteralPath $Src -Destination $Xml -Force -ErrorAction Stop
    if ($Mode -eq 'Audit') { Set-RuleOption -FilePath $Xml -Option 3 -ErrorAction Stop } else { Set-RuleOption -FilePath $Xml -Option 3 -Delete -ErrorAction Stop }
    Set-CIPolicyIdInfo -FilePath $Xml -PolicyName "$($Cfg.PolicyNamePrefix)-$Mode" -PolicyId $Label -ErrorAction Stop | Out-Null
    Set-CIPolicyVersion -FilePath $Xml -Version $Version -ErrorAction Stop

    # ---------------------------------------------------------------- gate: same GUID, only Audit Mode differs from the source, same rules
    $D = New-Object System.Xml.XmlDocument; $D.Load($Xml); $S = $D.SiPolicy
    $Ok = ($S.PolicyID -ieq $Guid -and $S.BasePolicyID -ieq $Guid -and $S.PolicyType -eq 'Base Policy')
    Add-WdacResult $R $(if ($Ok) { 'OK' } else { 'FAIL' }) "$Mode GUID" "$($S.PolicyID) / base $($S.BasePolicyID) / $($S.PolicyType) / v$($S.VersionEx) - PolicyGuid.txt $Guid"
    $OS = @($SrcDoc.SiPolicy.Rules.Rule.Option | Where-Object { $_ -and $_ -ne 'Enabled:Audit Mode' }); $OB = @($S.Rules.Rule.Option | Where-Object { $_ -and $_ -ne 'Enabled:Audit Mode' })
    $Diff = @(@($OS | Where-Object { $OB -notcontains $_ }) + @($OB | Where-Object { $OS -notcontains $_ }))
    $AuditOn = @($S.Rules.Rule.Option) -contains 'Enabled:Audit Mode'
    $OptOk = ($Diff.Count -eq 0 -and $AuditOn -eq ($Mode -eq 'Audit'))
    Add-WdacResult $R $(if ($OptOk) { 'OK' } else { 'FAIL' }) 'Options' "Audit Mode $(if ($AuditOn) { 'ON' } else { 'OFF' }); other options as in the source$(if ($Diff) { ' EXCEPT: ' + ($Diff -join ', ') }): $(($OB | Sort-Object) -join ', ')"
    # Option 18 is kept exactly as the source has it; say what it means for the FilePath rules (0 and 5 check their folders)
    $PathRules = Get-WdacFilePathRules $Xml
    $ProtectionOff = Test-WdacFilePathProtectionOff @($S.Rules.Rule.Option)
    Add-WdacResult $R 'OK' 'FilePath rules' "$($PathRules.Count) FilePath allow rule(s); $(if ($ProtectionOff) { "option 18 ($WdacOption18) is in the policy: Windows honors them on ANY folder, so every rule folder must be admin-only (0_GPO_pre-flight.ps1 and 5_GPO_validate_endpoint.ps1 check the ACLs)" } else { 'runtime FilePath rule protection is ON: Windows only honors them on admin-only folders' })"
    if ($Mode -eq 'Enforce' -and $PubAuditXml) {
        $OA = @((Get-WdacPolicyOptions $PubAuditXml) | Where-Object { $_ -ne 'Enabled:Audit Mode' }); $OE = @($OB | Sort-Object -Unique)
        $Delta = @(@($OA | Where-Object { $OE -notcontains $_ }) + @($OE | Where-Object { $OA -notcontains $_ }))
        Add-WdacResult $R $(if ($Delta.Count -eq 0) { 'OK' } else { 'FAIL' }) 'Options vs published Audit' $(if ($Delta.Count -eq 0) { "only Audit Mode differs from Audit v$($Pub['Audit'].Version)" } else { "differ from Audit v$($Pub['Audit'].Version) beyond Audit Mode: $($Delta -join ', ')" })
    }
    $Ns = New-Object System.Xml.XmlNamespaceManager $D.NameTable; $Ns.AddNamespace('s', 'urn:schemas-microsoft-com:sipolicy')
    $SNs = New-Object System.Xml.XmlNamespaceManager $SrcDoc.NameTable; $SNs.AddNamespace('s', 'urn:schemas-microsoft-com:sipolicy')
    foreach ($Node in 'EKUs', 'FileRules', 'Signers', 'SigningScenarios', 'UpdatePolicySigners', 'CiSigners') {
        $A = $SrcDoc.SelectSingleNode("/s:SiPolicy/s:$Node", $SNs); $B = $D.SelectSingleNode("/s:SiPolicy/s:$Node", $Ns)
        $Same = ("$($A.OuterXml)" -ceq "$($B.OuterXml)")
        Add-WdacResult $R $(if ($Same) { 'OK' } else { 'FAIL' }) "Identical <$Node>" $(if ($Same) { "as in the source: $(@($B.ChildNodes).Count) child node(s)" } else { 'differs from the source' })
    }
    Add-WdacResult $R 'OK' 'Rule counts' "signers $(@($S.Signers.Signer | Where-Object { $_ }).Count), allow $(@($S.FileRules.Allow | Where-Object { $_ }).Count), deny $(@($S.FileRules.Deny | Where-Object { $_ }).Count), fileattrib $(@($S.FileRules.FileAttrib | Where-Object { $_ }).Count)"
    # Portability: the base policy and every supplemental shipped with it must not name a user profile (WDAC-GPO-Common.ps1)
    foreach ($PX in @($Xml) + @($SupplementalXml)) {
        if (-not (Test-Path -LiteralPath $PX)) { Add-WdacResult $R 'FAIL' 'Supplemental XML' "$PX not found"; continue }
        foreach ($F in (Get-WdacPortabilityFindings $PX)) { Add-WdacResult $R $F.Status $F.Check $F.Detail }
    }
    if (@($R | Where-Object { $_.Status -eq 'FAIL' }).Count) { throw 'STOP: the package gate failed (see the table above). Nothing was compiled.' }

    # ---------------------------------------------------------------- optional supplementals (shipped unchanged)
    $Supps = @()
    foreach ($SX in $SupplementalXml) {
        $SD = New-Object System.Xml.XmlDocument; $SD.Load($SX)
        if ($SD.SiPolicy.PolicyType -ne 'Supplemental Policy' -or $SD.SiPolicy.BasePolicyID -ine $Guid) { throw "STOP: $SX is not a supplemental policy of $Guid." }
        $Supps += [pscustomobject]@{ Xml = $SX; Guid = $SD.SiPolicy.PolicyID; Version = $SD.SiPolicy.VersionEx; Name = ($SD.SiPolicy.Settings.Setting | Where-Object { $_.ValueName -eq 'Name' }).Value.String }
    }

    # ---------------------------------------------------------------- compile and write the manifest
    $Cip = Join-Path $Out "$Guid.cip"
    ConvertFrom-CIPolicy -XmlFilePath $Xml -BinaryFilePath $Cip -ErrorAction Stop | Out-Null
    $Policies = @([pscustomobject]@{ Type = 'Base'; PolicyGuid = $Guid; Version = $Version; Name = "$($Cfg.PolicyNamePrefix)-$Mode"; File = "$Guid.cip"; Sha256 = (Get-FileHash -LiteralPath $Cip -Algorithm SHA256).Hash; Bytes = (Get-Item -LiteralPath $Cip).Length })
    foreach ($Sp in $Supps) {
        $SCip = Join-Path $Out "$($Sp.Guid).cip"
        ConvertFrom-CIPolicy -XmlFilePath $Sp.Xml -BinaryFilePath $SCip -ErrorAction Stop | Out-Null
        $Policies += [pscustomobject]@{ Type = 'Supplemental'; PolicyGuid = $Sp.Guid; Version = $Sp.Version; Name = $Sp.Name; File = "$($Sp.Guid).cip"; Sha256 = (Get-FileHash -LiteralPath $SCip -Algorithm SHA256).Hash; Bytes = (Get-Item -LiteralPath $SCip).Length }
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Deploy-WDACPolicy.ps1') -Destination $Out -Force
    [pscustomobject]@{
        Mode = $Mode; BuiltAt = (Get-Date).ToString('o'); BuiltOn = $env:COMPUTERNAME; BuiltBy = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        SourceXml = $Src; SourceXmlSha256 = (Get-FileHash -LiteralPath $Src -Algorithm SHA256).Hash
        # The exact XML behind the .cip (on the reference device): 5_1 merges new rules into it, and an Enforce build compares with it
        PolicyXml = $Xml; PolicyXmlSha256 = (Get-FileHash -LiteralPath $Xml -Algorithm SHA256).Hash; PolicyIdLabel = $Label
        DeployScriptSha256 = (Get-FileHash -LiteralPath (Join-Path $Out 'Deploy-WDACPolicy.ps1') -Algorithm SHA256).Hash
        # Read by Deploy-WDACPolicy.ps1: the CodeIntegrity log is raised to this size on every device (never lowered)
        CILogSizeMB = $Cfg.CILogSizeMB
        Policies = $Policies
        # Read by 5_GPO_validate_endpoint.ps1: the FilePath rule folders must be admin-only on every device. Without option 18 Windows
        # ignores a rule on a user-writable folder; with option 18 (Options below) it honors it, so users could run files from there.
        FilePathRules = $PathRules
        Options = (Get-WdacPolicyOptions $Xml)
        # Enforce only: the Audit policy behind it, as checked above
        AuditCheck = $(if ($Mode -eq 'Enforce') { [pscustomobject]$AuditCheck } else { $null })
    } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $Out 'manifest.json') -Encoding UTF8
    foreach ($P in $Policies) { Add-WdacResult $R 'OK' "$Mode package" "$($P.Type) $($P.Name) v$($P.Version) - $($P.File) $($P.Bytes) bytes SHA-256 $($P.Sha256)" }
    Set-Content -LiteralPath (Join-Path $Cfg.PackageRoot "latest-$Mode.txt") -Value $Pkg -Encoding Ascii
    Add-WdacResult $R 'OK' 'Package folder' "$Out (recorded in $(Join-Path $Cfg.PackageRoot "latest-$Mode.txt"))"
    $Failed = 0
    Write-Host "Next: .\2_GPO_create_gpos.ps1 -Mode $Mode, then .\4_GPO_validate_gpos.ps1 -Mode $Mode" -ForegroundColor Cyan
}
catch { Add-WdacResult $R 'FAIL' 'Build' $_.Exception.Message }
finally {
    $Failed = [math]::Max($Failed, (Write-WdacResults $R $Cfg "Package build ($Mode)"))
    Stop-WdacTranscript
}
if ($Failed) { exit 1 }
