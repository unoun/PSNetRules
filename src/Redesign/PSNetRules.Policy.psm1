# Classification policy: ordered match/disposition data (spec section 3).
# The bundled defaults are referenced, never copied into the config
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'PSNetRules.Predicate.psm1') -DisableNameChecking
$script:NRDispositions = @('ignore', 'deviation', 'manage', 'report')
$script:NRBaselines = @('systemDefaults')
function ConvertTo-NRPolicy {
    # Boundary conversion from parsed JSON to the internal invariant shape:
    # hashtable with id/match/disposition and optional baseline.
    [CmdletBinding()] [OutputType([hashtable])]
    param([Parameter(Mandatory)] [object] $InputObject)
    $match = @{}
    foreach ($property in $InputObject.match.PSObject.Properties) {
        $match[$property.Name] = $property.Value
    }
    $policy = @{
        id          = [string]$InputObject.id
        match       = $match
        disposition = [string]$InputObject.disposition
        baseline    = $null
    }
    if ($InputObject.PSObject.Properties['baseline']) {
        $policy.baseline = [string]$InputObject.baseline
    }
    $policy
}
function Read-NRPolicyFile {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
    $parsed = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    $policies = foreach ($item in @($parsed.policies)) {
        ConvertTo-NRPolicy -InputObject $item
    }
    $disabled = @()
    if ($parsed.PSObject.Properties['disabledDefaultIds']) {
        $disabled = @($parsed.disabledDefaultIds)
    }
    [pscustomobject]@{
        Policies           = @($policies)
        DisabledDefaultIds = $disabled
    }
}
function Get-NRDefaultPolicy {
    [CmdletBinding()] param()
    $path = Join-Path $PSScriptRoot 'default-policies.json'
    (Read-NRPolicyFile -Path $path).Policies
}
function Merge-NRPolicy {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $UserPolicy,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $DefaultPolicy,
        [AllowEmptyCollection()] [array] $DisabledDefaultId = @()
    )
    $userIds = @($UserPolicy | ForEach-Object { $_.id })
    $keptDefaults = foreach ($policy in $DefaultPolicy) {
        if ($policy.id -notin $userIds -and $policy.id -notin $DisabledDefaultId) {
            $policy
        }
    }
    @($UserPolicy) + @($keptDefaults)
}
function Test-NRPolicySet {
    # Returns validation error strings; empty means valid. Covers unknown
    # predicate fields, invalid regexes, duplicate ids, unknown dispositions
    # and baselines, and disabled ids that name no default.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Policy,
        [AllowEmptyCollection()] [array] $DefaultPolicy = @(),
        [AllowEmptyCollection()] [array] $DisabledDefaultId = @()
    )
    $errors = [System.Collections.Generic.List[string]]::new()
    $seenIds = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($item in $Policy) {
        if (-not $seenIds.Add($item.id)) {
            $errors.Add("duplicate policy id '$($item.id)'")
        }
        if ($item.disposition -notin $script:NRDispositions) {
            $errors.Add("policy '$($item.id)': unknown disposition '$($item.disposition)'")
        }
        if ($item.disposition -eq 'deviation' -and $item.baseline -notin $script:NRBaselines) {
            $errors.Add("policy '$($item.id)': unsupported baseline '$($item.baseline)'")
        }
        foreach ($specError in Test-NRPredicateSpec -Match $item.match) {
            $errors.Add("policy '$($item.id)': $specError")
        }
    }
    $defaultIds = @($DefaultPolicy | ForEach-Object { $_.id })
    foreach ($disabledId in $DisabledDefaultId) {
        if ($disabledId -notin $defaultIds) {
            $errors.Add("disabledDefaultIds names unknown default policy '$disabledId'")
        }
    }
    $errors.ToArray()
}
function Test-NRConditionImplied {
    # Whether matching the later condition guarantees matching the
    # earlier one, for the cases decidable without a regex solver:
    # identical values, a universal earlier regex, an earlier literal
    # regex contained in the later pattern, and anchored literal
    # prefixes. Anything else is treated as not implied, so the
    # warning never claims unreachability it cannot prove.
    [CmdletBinding()] [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $Field,
        [AllowNull()] [object] $Earlier, [AllowNull()] [object] $Later)
    if ($Earlier -eq $Later) { $true; return }
    if ($Field -notlike '*Regex') { $false; return }
    $earlierText = [string]$Earlier; $laterText = [string]$Later
    if ($earlierText -in '.*', '^.*$', '^', '') { $true; return }
    $literal = $earlierText -replace '^\^', '' -replace '\$$', ''
    if ($literal -match '^[A-Za-z0-9 _./\\:-]+$' -and
        $laterText.Contains($literal)) { $true; return }
    $false
}
function Get-NRPolicyShadow {
    # How an earlier policy relates to a later one: 'shadow' when it
    # always wins, the boolean field name when it covers one side of a
    # split the later policy leaves open, or $null.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Earlier,
        [Parameter(Mandatory)] [hashtable] $Later)
    $splitField = $null
    foreach ($field in $Earlier.match.Keys) {
        $laterValue = $Later.match[$field]
        if (Test-NRConditionImplied -Field $field `
                -Earlier $Earlier.match[$field] -Later $laterValue) { continue }
        if ($null -eq $laterValue -and $Earlier.match[$field] -is [bool] -and
            -not $splitField) { $splitField = $field; continue }
        return $null
    }
    if ($splitField) { $splitField } else { 'shadow' }
}
function Get-NRUnreachablePolicy {
    # A policy is unreachable when an earlier policy always wins over
    # it, or when two earlier policies split a boolean field both ways
    # with otherwise-implied conditions, covering every later match.
    [CmdletBinding()]
    [OutputType([array])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Policy)
    $unreachable = [System.Collections.Generic.List[string]]::new()
    for ($later = 1; $later -lt $Policy.Count; $later++) {
        $coveredBoolean = @{}
        for ($earlier = 0; $earlier -lt $later; $earlier++) {
            $shadow = Get-NRPolicyShadow -Earlier $Policy[$earlier] -Later $Policy[$later]
            if ($shadow -eq 'shadow') { $unreachable.Add($Policy[$later].id) }
            elseif ($shadow) {
                $coveredBoolean["$shadow=$($Policy[$earlier].match[$shadow])"] = $true
                if ($coveredBoolean["$shadow=True"] -and
                    $coveredBoolean["$shadow=False"]) {
                    $unreachable.Add($Policy[$later].id)
                }
            }
        }
    }
    @($unreachable | Select-Object -Unique)
}
function Get-NRDisposition {
    # First matching policy wins; no match means report. The result carries
    # per-policy verdicts up to the match so explain can show its work.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Policy,
        [switch] $Explain
    )
    $evaluated = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Policy) {
        $matched = Test-NRPredicate -Rule $Rule -Match $item.match
        if ($Explain) {
            $evaluated.Add([pscustomobject]@{
                    PolicyId   = $item.id
                    Matched    = $matched
                    Conditions = @(Get-NRConditionResult -Rule $Rule -Match $item.match)
                })
        }
        if ($matched) {
            [pscustomobject]@{
                PolicyId    = $item.id
                Disposition = $item.disposition
                Baseline    = $item.baseline
                Evaluated   = $evaluated.ToArray()
            }
            return
        }
    }
    [pscustomobject]@{
        PolicyId    = $null
        Disposition = 'report'
        Baseline    = $null
        Evaluated   = $evaluated.ToArray()
    }
}
Export-ModuleMember -Function Read-NRPolicyFile, Get-NRDefaultPolicy, Merge-NRPolicy,
    Test-NRPolicySet, Get-NRUnreachablePolicy, Get-NRDisposition