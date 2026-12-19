# Predicate engine shared by policy evaluation, search, backup targeting,
# and garbage filtering (spec sections 3 and 14).
#
# A predicate is a hashtable of field conditions combined with AND. Rule
# records are hashtables with camelCase keys; missing keys are treated as
# $null at this boundary. Condition kinds are data, not branches per field:
#   regex    - case-insensitive regular expression with a match timeout
#   boolean  - truth-value equality
#   equality - case-insensitive string equality (PowerShell -eq semantics)
Set-StrictMode -Version Latest

$script:NRPredicateFields = [ordered]@{
    nameRegex         = @{ RuleKey = 'name'; Kind = 'regex' }
    groupRegex        = @{ RuleKey = 'group'; Kind = 'regex' }
    ownerRegex        = @{ RuleKey = 'owner'; Kind = 'regex' }
    programRegex      = @{ RuleKey = 'program'; Kind = 'regex' }
    displayNameRegex  = @{ RuleKey = 'displayName'; Kind = 'regex' }
    inSystemDefaults  = @{ RuleKey = 'inSystemDefaults'; Kind = 'boolean' }
    hasPackage        = @{ RuleKey = 'hasPackage'; Kind = 'boolean' }
    enabled           = @{ RuleKey = 'enabled'; Kind = 'boolean' }
    direction         = @{ RuleKey = 'direction'; Kind = 'equality' }
    action            = @{ RuleKey = 'action'; Kind = 'equality' }
    class             = @{ RuleKey = 'class'; Kind = 'equality' }
    protocol          = @{ RuleKey = 'protocol'; Kind = 'equality' }
    profile           = @{ RuleKey = 'profile'; Kind = 'equality' }
}

$script:NRRegexTimeout = [System.TimeSpan]::FromMilliseconds(100)

function Get-NRCompiledRegex {
    [CmdletBinding()]
    [OutputType([regex])]
    param([Parameter(Mandatory)] [string] $Pattern)
    $options = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    [regex]::new($Pattern, $options, $script:NRRegexTimeout)
}

<#
.SYNOPSIS
    Validates a predicate and returns error strings.
#>
function Test-NRPredicateSpec {
    # Returns a list of validation error strings; empty means valid.
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Match)
    $errors = [System.Collections.Generic.List[string]]::new()
    foreach ($field in $Match.Keys) {
        if (-not $script:NRPredicateFields.Contains($field)) {
            $errors.Add("unknown predicate field '$field'")
            continue
        }
        if ($script:NRPredicateFields[$field].Kind -eq 'regex') {
            try {
                $null = Get-NRCompiledRegex -Pattern ([string]$Match[$field])
            }
            catch {
                $errors.Add("invalid regular expression for '$field': $($_.Exception.Message)")
            }
        }
    }
    $errors.ToArray()
}

<#
.SYNOPSIS
    Evaluates each predicate condition and returns per-condition verdicts.
#>
function Get-NRConditionResult {
    # Per-condition verdicts, used by explain and by Test-NRPredicate.
    # The predicate is assumed validated by Test-NRPredicateSpec.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [hashtable] $Match
    )
    foreach ($field in $Match.Keys) {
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
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Kind,
        [AllowNull()] [object] $Actual,
        [AllowNull()] [object] $Expected
    )
    switch ($Kind) {
        'regex' {
            $regex = Get-NRCompiledRegex -Pattern ([string]$Expected)
            $regex.IsMatch([string]$Actual)
        }
        'boolean' { [bool]$Actual -eq [bool]$Expected }
        default { $Actual -eq $Expected }
    }
}

<#
.SYNOPSIS
    Tests whether a rule record matches every predicate condition.
#>
function Test-NRPredicate {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [hashtable] $Match
    )
    # Direct evaluation without verdict objects: capture runs this for
    # every rule against every policy, and object creation dominated.
    foreach ($field in $Match.Keys) {
        $spec = $script:NRPredicateFields[$field]
        $matched = Test-NRCondition -Kind $spec.Kind `
            -Actual $Rule[$spec.RuleKey] -Expected $Match[$field]
        if (-not $matched) { $false; return }
    }
    $true
}

Export-ModuleMember -Function Test-NRPredicateSpec, Get-NRConditionResult, Test-NRPredicate
