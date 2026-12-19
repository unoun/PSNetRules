# Read-only queries over the latest capture (spec sections 3.1, 14):
# explain, validate, policy dry-run, and search. Search shares the
# predicate engine with policy evaluation; its text form is documented
# in spec section 14.
Set-StrictMode -Version Latest

foreach ($moduleName in 'Predicate', 'Policy', 'Classify') {
    Import-Module (Join-Path $PSScriptRoot "PSNetRules.$moduleName.psm1") -DisableNameChecking
}

$script:NRSearchRegexFields = @{
    name = 'nameRegex'; group = 'groupRegex'; owner = 'ownerRegex'
    program = 'programRegex'; displayName = 'displayNameRegex'
}
$script:NRSearchBooleanFields = @('inSystemDefaults', 'hasPackage', 'enabled')

<#
.SYNOPSIS
    Parses search predicate text into a predicate hashtable.
#>
function ConvertFrom-NRSearchText {
    # Form: field=value (equality), field~regex, comma-separated, ANDed.
    # Boolean fields accept true/false. Regex values may contain commas
    # only inside a character class or group is NOT supported; keep each
    # condition comma-free.
    [CmdletBinding()]
    [OutputType([hashtable])]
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

<#
.SYNOPSIS
    Returns rules matching a search predicate.
#>
function Search-NRRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Snapshot,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Match
    )
    $predicate = ConvertFrom-NRSearchText -Text $Match
    foreach ($rule in @($Snapshot['rules'])) {
        if (Test-NRPredicate -Rule $rule -Match $predicate) { $rule }
    }
}

<#
.SYNOPSIS
    Explains one rule by exact Name.
#>
function Get-NRExplain {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Snapshot,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Policy,
        [Parameter(Mandatory)] [object] $Declaration,
        [AllowNull()] [object] $RecordSummary,
        [Parameter(Mandatory)] [string] $Name
    )
    $rule = @($Snapshot['rules'] | Where-Object { $_.name -eq $Name }) |
        Select-Object -First 1
    $declared = @($Declaration.Deviations | Where-Object { $_.name -eq $Name })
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
        Anomalies         = @(Get-NRClassAnomaly -Class $rule.class -Rule $rule)
        DeclaredDeviation = $declared
        FirstSeen         = $firstSeen
        LastSeen          = $lastSeen
        RecordTemplates   = @()
    }
}

<#
.SYNOPSIS
    Validates policies and declarations, returning errors and warnings.
#>
function Test-NRConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Policy,
        [AllowEmptyCollection()] [array] $DefaultPolicy = @(),
        [AllowEmptyCollection()] [array] $DisabledDefaultId = @(),
        [Parameter(Mandatory)] [object] $Declaration
    )
    $errors = [System.Collections.Generic.List[string]]::new()
    foreach ($item in Test-NRPolicySet -Policy $Policy -DefaultPolicy $DefaultPolicy `
            -DisabledDefaultId $DisabledDefaultId) {
        $errors.Add($item)
    }
    $policyIds = @($Policy | ForEach-Object { $_.id })
    foreach ($deviation in @($Declaration.Deviations)) {
        if (-not $deviation.PSObject.Properties['name'] -or -not $deviation.name) {
            $errors.Add('declaration deviation without a name')
            continue
        }
        if ($deviation.PSObject.Properties['policy'] -and
            $deviation.policy -notin $policyIds) {
            $errors.Add("declaration for '$($deviation.name)' names unknown policy '$($deviation.policy)'")
        }
        if (-not $deviation.PSObject.Properties['enabled']) {
            $errors.Add("declaration for '$($deviation.name)' has no enabled value")
        }
    }
    foreach ($accepted in @($Declaration.Accepted)) {
        if (-not $accepted.PSObject.Properties['templateKey'] -or
            -not $accepted.templateKey) {
            $errors.Add('accepted declaration without a templateKey')
        }
    }
    $warnings = @(Get-NRUnreachablePolicy -Policy $Policy |
        ForEach-Object { "policy '$_' is unreachable (shadowed by an earlier policy)" })
    [pscustomobject]@{
        Errors   = $errors.ToArray()
        Warnings = $warnings
        Valid    = $errors.Count -eq 0
    }
}

<#
.SYNOPSIS
    Lists rules whose disposition would change under new policies.
#>
function Get-NRPolicyDryRun {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Snapshot,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Policy
    )
    foreach ($rule in @($Snapshot['rules'])) {
        $next = Get-NRDisposition -Rule $rule -Policy $Policy
        if ($next.Disposition -ne $rule.disposition -or
            $next.PolicyId -ne $rule.policyId) {
            [pscustomobject]@{
                Name            = $rule.name
                Class           = $rule.class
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
