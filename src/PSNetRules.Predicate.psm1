# Predicate engine shared by policy evaluation, search, backup targeting,
# and garbage filtering (spec sections 3 and 14).
Set-StrictMode -Version Latest
$script:NRPredicateFields = [ordered]@{
    nameRegex = @{ RuleKey = 'name'; Kind = 'regex' }; groupRegex = @{ RuleKey = 'group'; Kind = 'regex' }
    ownerRegex = @{ RuleKey = 'owner'; Kind = 'regex' }; programRegex = @{ RuleKey = 'program'; Kind = 'regex' }
    displayNameRegex = @{ RuleKey = 'displayName'; Kind = 'regex' }; packageFamilyNameRegex = @{ RuleKey = 'packageFamilyName'; Kind = 'regex' }
    groupPackageNameRegex = @{ RuleKey = 'groupPackageName'; Kind = 'regex' }; localPortRegex = @{ RuleKey = 'localPort'; Kind = 'regex' }; inSystemDefaults = @{ RuleKey = 'inSystemDefaults'; Kind = 'boolean' }
    hasPackage = @{ RuleKey = 'hasPackage'; Kind = 'boolean' }; hasPackageFamilyName = @{ RuleKey = 'hasPackageFamilyName'; Kind = 'boolean' }
    hasGroupPackageName = @{ RuleKey = 'hasGroupPackageName'; Kind = 'boolean' }; enabled = @{ RuleKey = 'enabled'; Kind = 'boolean' }; direction = @{ RuleKey = 'direction'; Kind = 'equality' }
    action = @{ RuleKey = 'action'; Kind = 'equality' }; class = @{ RuleKey = 'class'; Kind = 'equality' }
    protocol = @{ RuleKey = 'protocol'; Kind = 'equality' }; profile = @{ RuleKey = 'profile'; Kind = 'equality' }
    localPort = @{ RuleKey = 'localPort'; Kind = 'equality' }; interfaceAlias = @{ RuleKey = 'interfaceAlias'; Kind = 'equality' }
    service = @{ RuleKey = 'service'; Kind = 'equality' }
}
$script:NRRegexTimeout = [System.TimeSpan]::FromMilliseconds(100)
function Get-NRCompiledRegex {
    [CmdletBinding()] [OutputType([regex])]
    param([Parameter(Mandatory)] [string] $Pattern)
    $options = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    [regex]::new($Pattern, $options, $script:NRRegexTimeout)
}
function Test-NRPredicateFieldSpec {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Field,
        [AllowNull()] [object] $Value)
    if ($Field -eq 'not') {
        # 'not' holds when the nested match does not.
        if ($Value -isnot [System.Collections.IDictionary]) { "'not' needs a nested match object" }
        else { Test-NRPredicateSpec -Match $Value }
        return
    }
    if (-not $script:NRPredicateFields.Contains($Field)) {
        "unknown predicate field '$Field'"; return
    }
    if ($script:NRPredicateFields[$Field].Kind -ne 'regex') { return }
    try { $null = Get-NRCompiledRegex -Pattern ([string]$Value) }
    catch { "invalid regular expression for '$Field': $($_.Exception.Message)" }
}
function Test-NRPredicateSpec {
    # Validation error strings; empty means valid.
    [CmdletBinding()] param([Parameter(Mandatory)] [System.Collections.IDictionary] $Match)
    foreach ($field in $Match.Keys) {
        Test-NRPredicateFieldSpec -Field $field -Value $Match[$field]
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
            $regex = Get-NRCompiledRegex -Pattern ([string]$Expected)
            $regex.IsMatch([string]$Actual)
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
