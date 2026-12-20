# Read-only queries over the latest capture (spec sections 3.1, 14):
# explain, validate, policy dry-run, and search.
Set-StrictMode -Version Latest
foreach ($moduleName in 'Predicate', 'Policy', 'Declaration') {
    Import-Module (Join-Path $PSScriptRoot "PSNetRules.$moduleName.psm1") -DisableNameChecking
}
$script:NRSearchRegexFields = @{
    name = 'nameRegex'; group = 'groupRegex'; owner = 'ownerRegex'
    program = 'programRegex'; displayName = 'displayNameRegex'
    packageFamily = 'packageFamilyRegex'
}
$script:NRSearchBooleanFields = @('inSystemDefaults', 'hasPackage', 'hasPackageFamily', 'enabled')
function ConvertFrom-NRSearchText {
    # Form: field=value (equality), field~regex, comma-separated, ANDed.
    # Boolean fields accept true/false. Regex values may contain commas
    # only inside a character class or group is NOT supported; keep each
    # condition comma-free.
    [CmdletBinding()] [OutputType([hashtable])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)
    $match = @{}
    if (-not $Text.Trim()) { $match; return }
    foreach ($condition in $Text -split ',') {
        if ($condition -notmatch '^\s*(?<field>[A-Za-z]+)\s*(?<op>[=~])\s*(?<value>.*)$') {
            throw "Invalid search condition '$condition': expected field=value or field~regex"
        }
        $field = $Matches.field
        $value = $Matches.value.Trim()
        if ($Matches.op -eq '~') {
            if (-not $script:NRSearchRegexFields.ContainsKey($field)) {
                throw "Field '$field' does not support ~ (regex) search"
            }
            $match[$script:NRSearchRegexFields[$field]] = $value
        }
        elseif ($field -in $script:NRSearchBooleanFields) {
            if ($value -notin 'true', 'false') {
                throw "Field '$field' expects true or false, got '$value'"
            }
            $match[$field] = $value -eq 'true'
        }
        else {
            $match[$field] = $value
        }
    }
    $errors = @(Test-NRPredicateSpec -Match $match)
    if ($errors.Count -gt 0) { throw ($errors -join '; ') }
    $match
}
function Search-NRRule {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Snapshot,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Match
    )
    $predicate = ConvertFrom-NRSearchText -Text $Match
    foreach ($rule in @($Snapshot['rules'])) {
        if (Test-NRPredicate -Rule $rule -Match $predicate) { $rule }
    }
}
function Get-NRExplain {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Snapshot,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Policy,
        [Parameter(Mandatory)] [object] $Declaration,
        [AllowNull()] [object] $RecordSummary,
        [Parameter(Mandatory)] [string] $Name
    )
    $rule = @($Snapshot['rules'] | Where-Object { $_.name -eq $Name }) |
        Select-Object -First 1
    $declared = @(Get-NRDeclarationSection -Declaration $Declaration -Kind deviation |
        Where-Object { $_['name'] -eq $Name })
    if (-not $rule) {
        $seen = @()
        if ($RecordSummary) {
            $seen = @($RecordSummary.Templates.Values |
                Where-Object { $_.Key -match [regex]::Escape($Name.ToLowerInvariant()) })
        }
        [pscustomobject]@{
            Name = $Name; Found = $false; Rule = $null; Disposition = $null
            Anomalies = @(); DeclaredDeviation = $declared
            FirstSeen = $null; LastSeen = $null; RecordTemplates = $seen
        }
        return
    }
    $disposition = Get-NRDisposition -Rule $rule -Policy $Policy -Explain
    $firstSeen = $null
    $lastSeen = $null
    if ($RecordSummary -and $RecordSummary.Templates.ContainsKey($rule.templateKey)) {
        $entry = $RecordSummary.Templates[$rule.templateKey]
        $firstSeen = $entry.FirstSeen
        $lastSeen = $entry.LastSeen
    }
    [pscustomobject]@{
        Name              = $Name
        Found             = $true
        Rule              = $rule
        Disposition       = $disposition
        Anomalies         = @($disposition.Anomalies)
        DeclaredDeviation = $declared
        FirstSeen         = $firstSeen
        LastSeen          = $lastSeen
        RecordTemplates   = @()
    }
}
function Test-NRConfiguration {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Policy,
        [System.Collections.IDictionary] $DefaultPolicy = @{ classDefinitions = @(); dispositionOverrides = @() },
        [AllowEmptyCollection()] [array] $DisabledDefaultId = @(),
        [Parameter(Mandatory)] [object] $Declaration
    )
    $errors = @(
        Test-NRPolicySet -Policy $Policy -DefaultPolicy $DefaultPolicy `
            -DisabledDefaultId $DisabledDefaultId
        Get-NRDeclarationError -Declaration $Declaration `
            -PolicyId @(@($Policy['classDefinitions']) + @($Policy['dispositionOverrides']) | ForEach-Object { $_.id })
    )
    $warnings = @(Get-NRUnreachablePolicy -Policy $Policy |
        ForEach-Object { "policy '$_' is unreachable (shadowed by an earlier item in the same list)" })
    [pscustomobject]@{
        Errors = $errors; Warnings = $warnings; Valid = $errors.Count -eq 0
    }
}
function Get-NRPolicyDryRun {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Snapshot,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Policy
    )
    foreach ($rule in @($Snapshot['rules'])) {
        $next = Get-NRDisposition -Rule $rule -Policy $Policy
        if ($next.Disposition -ne $rule.disposition -or
            $next.PolicyId -ne $rule.policyId -or
            $next.Class -ne $rule.class) {
            [pscustomobject]@{
                Name            = $rule.name
                Class           = $rule.class
                ToClass         = $next.Class
                FromDisposition = $rule.disposition
                FromPolicy      = $rule.policyId
                ToDisposition   = $next.Disposition
                ToPolicy        = $next.PolicyId
            }
        }
    }
}
Export-ModuleMember -Function ConvertFrom-NRSearchText, Search-NRRule, Get-NRExplain,
    Test-NRConfiguration, Get-NRPolicyDryRun