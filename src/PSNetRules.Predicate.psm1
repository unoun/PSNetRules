# Predicate engine shared by policy evaluation, search, backup targeting,
# and garbage filtering (spec sections 3 and 14).
Set-StrictMode -Version Latest
$script:NRPredicateFields = [ordered]@{}
foreach ($field in 'name', 'group', 'owner', 'program', 'displayName',
    'packageFamilyName', 'groupPackageName', 'localPort') {
    $script:NRPredicateFields["${field}Regex"] = @{ RuleKey = $field; Kind = 'regex' }
}
foreach ($field in 'inSystemDefaults', 'hasPackage', 'hasPackageFamilyName',
    'hasGroupPackageName', 'enabled') {
    $script:NRPredicateFields[$field] = @{ RuleKey = $field; Kind = 'boolean' }
}
foreach ($field in 'direction', 'action', 'class', 'protocol', 'profile',
    'localPort', 'interfaceAlias', 'service') {
    $script:NRPredicateFields[$field] = @{ RuleKey = $field; Kind = 'equality' }
}
$script:NRRegexTimeout = [System.TimeSpan]::FromMilliseconds(100)
function Test-NRPredicateSpec {
    # Validation error strings; empty means valid.
    [CmdletBinding()] param([Parameter(Mandatory)] [System.Collections.IDictionary] $Match)
    foreach ($field in $Match.Keys) {
        $value = $Match[$field]
        if ($field -eq 'not') {
            # 'not' holds when the nested match does not.
            if ($value -isnot [System.Collections.IDictionary]) {
                "'not' needs a nested match object"
            } else { Test-NRPredicateSpec -Match $value }
            continue
        }
        if (-not $script:NRPredicateFields.Contains($field)) {
            "unknown predicate field '$field'"; continue
        }
        if ($script:NRPredicateFields[$field].Kind -ne 'regex') { continue }
        try {
            $null = [regex]::new([string]$value,
                [System.Text.RegularExpressions.RegexOptions]::IgnoreCase,
                $script:NRRegexTimeout)
        } catch {
            "invalid regular expression for '$field': $($_.Exception.Message)"
        }
    }
}
function Get-NRConditionResult {
    # Per-condition verdicts for explain; predicate assumed validated.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Match
    )
    foreach ($field in $Match.Keys) {
        if ($field -eq 'not') {
            $nested = Test-NRPredicate -Rule $Rule -Match $Match[$field]
            [pscustomobject]@{ Field = 'not'; Expected = $Match[$field]
                Actual = $nested; Matched = -not $nested
            }
            continue
        }
        $spec = $script:NRPredicateFields[$field]
        $actual = $Rule[$spec.RuleKey]
        $expected = $Match[$field]
        [pscustomobject]@{
            Field    = $field
            Expected = $expected
            Actual   = $actual
            Matched  = Test-NRCondition -Kind $spec.Kind -Actual $actual -Expected $expected
        }
    }
}
function Test-NRCondition {
    [CmdletBinding()] [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Kind,
        [AllowNull()] [object] $Actual,
        [AllowNull()] [object] $Expected
    )
    switch ($Kind) {
        'regex' {
            [regex]::new([string]$Expected,
                [System.Text.RegularExpressions.RegexOptions]::IgnoreCase,
                $script:NRRegexTimeout).IsMatch([string]$Actual)
        }
        'boolean' { [bool]$Actual -eq [bool]$Expected }
        default { $Actual -eq $Expected }
    }
}
function Test-NRPredicate {
    [CmdletBinding()] [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Match
    )
    # Direct evaluation: capture runs this for every rule and policy.
    foreach ($field in $Match.Keys) {
        if ($field -eq 'not') {
            if (Test-NRPredicate -Rule $Rule -Match $Match[$field]) {
                $false; return
            } else { continue }
        }
        $spec = $script:NRPredicateFields[$field]
        $matched = Test-NRCondition -Kind $spec.Kind -Actual $Rule[$spec.RuleKey] -Expected $Match[$field]
        if (-not $matched) { $false; return }
    }
    $true
}
Export-ModuleMember -Function Test-NRPredicateSpec, Get-NRConditionResult, Test-NRPredicate
