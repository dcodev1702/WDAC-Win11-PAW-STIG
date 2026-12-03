function New-WdacResults { return , (New-Object System.Collections.Generic.List[object]) }

function Add-WdacResult($List, [string]$Status, [string]$Check, [string]$Detail) {
    $List.Add([pscustomobject]@{ Status = $Status; Check = $Check; Detail = $Detail })
}

# The leading comma keeps collections intact when called from either PowerShell edition.
function Get-WdacPolicyOptions([string]$XmlPath) {
    $D = New-Object System.Xml.XmlDocument; $D.Load($XmlPath)
    return , @(@($D.SiPolicy.Rules.Rule | ForEach-Object { "$($_.Option)" } | Where-Object { $_ }) | Sort-Object -Unique)
}

# Merge-CIPolicy renames IDs. Compare rule content and memberships, resolving references by content too.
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

function Get-WdacMissingRules([string]$Reference, [string]$Difference) {
    $Want = Get-WdacRuleSignatures $Reference; $Have = Get-WdacRuleSignatures $Difference
    return , @($Want | Where-Object { -not $Have.Contains($_) })
}
