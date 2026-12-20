# Classification policy: ordered match/class/disposition/anomaly data
# (spec sections 2 and 3). default-policies.json is the canonical
# default class/anomaly definition, referenced, never copied.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'PSNetRules.Predicate.psm1') -DisableNameChecking
$script:NRDispositions = @('ignore', 'deviation', 'manage', 'report')
$script:NRBaselines = @('systemDefaults')
function ConvertTo-NRMatch {
    # Parsed JSON match object to hashtable; 'not' nests a match.
    [CmdletBinding()] [OutputType([hashtable])]
    param([Parameter(Mandatory)] [object] $InputObject)
    $match = @{}
    foreach ($property in $InputObject.PSObject.Properties) {
        $match[$property.Name] = if ($property.Name -eq 'not') {
            ConvertTo-NRMatch -InputObject $property.Value
        } else { $property.Value }
    }
    $match
}
function ConvertTo-NRPolicy {
    # Boundary conversion from parsed JSON. Without class a policy only
    # decides the disposition; class comes from a later class policy.
    [CmdletBinding()] [OutputType([hashtable])]
    param([Parameter(Mandatory)] [object] $InputObject)
    $known = 'id', 'class', 'match', 'disposition', 'baseline', 'anomalies'
    $policy = @{ id = [string]$InputObject.id; class = $null; baseline = $null
        match = ConvertTo-NRMatch -InputObject $InputObject.match
        disposition = [string]$InputObject.disposition; anomalies = @()
        unknownKeys = @($InputObject.PSObject.Properties.Name |
            Where-Object { $_ -notin $known }) }
    foreach ($key in 'class', 'baseline') {
        if ($InputObject.PSObject.Properties[$key]) {
            $policy[$key] = [string]$InputObject.$key } }
    if ($InputObject.PSObject.Properties['anomalies']) {
        $policy.anomalies = @($InputObject.anomalies | ForEach-Object {
                @{ name = [string]$_.name
                    match = ConvertTo-NRMatch -InputObject $_.match } })
    }
    $policy
}
function Read-NRPolicyFile {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
    $parsed = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    $disabled = @()
    if ($parsed.PSObject.Properties['disabledDefaultIds']) {
        $disabled = @($parsed.disabledDefaultIds)
    }
    [pscustomobject]@{ DisabledDefaultIds = $disabled
        Policies = @($parsed.policies | ForEach-Object {
                ConvertTo-NRPolicy -InputObject $_ }) }
}
function Get-NRDefaultPolicy {
    [CmdletBinding()] param()
    (Read-NRPolicyFile (Join-Path $PSScriptRoot 'default-policies.json')).Policies }
function Merge-NRPolicy {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $UserPolicy,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $DefaultPolicy,
        [AllowEmptyCollection()] [array] $DisabledDefaultId = @())
    $userIds = @($UserPolicy | ForEach-Object { $_.id })
    @($UserPolicy) + @($DefaultPolicy | Where-Object {
            $_.id -notin $userIds -and $_.id -notin $DisabledDefaultId })
}
function Test-NRPolicyMatchSpec {
    # Predicate errors for a policy/anomaly match. Class is policy
    # output, not a match input; search etc. can still filter by it.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Match)
    if ($Match.ContainsKey('class')) { "'class' cannot be used in a policy match" }
    if ($Match['not'] -is [hashtable]) {
        Test-NRPolicyMatchSpec -Match $Match['not']
    }
    Test-NRPredicateSpec -Match $Match
}
function Test-NRPolicyItemError {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Item)
    foreach ($key in @($Item['unknownKeys'])) {
        if ($key) { "policy '$($Item.id)': unknown key '$key'" }
    }
    if ($Item.disposition -notin $script:NRDispositions) {
        "policy '$($Item.id)': unknown disposition '$($Item.disposition)'"
    }
    if ($Item.disposition -eq 'deviation' -and
        $Item.baseline -notin $script:NRBaselines) {
        "policy '$($Item.id)': unsupported baseline '$($Item.baseline)'"
    }
    if ($null -ne $Item['class'] -and -not $Item['class']) {
        "policy '$($Item.id)': class must not be empty"
    }
    foreach ($specError in Test-NRPolicyMatchSpec -Match $Item.match) {
        "policy '$($Item.id)': $specError"
    }
    Test-NRPolicyAnomalyError -Item $Item
}
function Test-NRPolicyAnomalyError {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Item)
    $names = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($anomaly in @($Item['anomalies'])) {
        if (-not $anomaly) { continue }
        if (-not $Item['class']) { "policy '$($Item.id)': anomalies need a class" }
        if (-not $anomaly.name -or -not $names.Add($anomaly.name)) {
            "policy '$($Item.id)': anomaly names must be unique and non-empty"
        }
        foreach ($specError in Test-NRPolicyMatchSpec -Match $anomaly.match) {
            "policy '$($Item.id)' anomaly '$($anomaly.name)': $specError"
        }
    }
}
function Test-NRPolicySet {
    # Validation errors; empty means valid: duplicate ids, per-item
    # shape, disabled ids naming no default.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Policy,
        [AllowEmptyCollection()] [array] $DefaultPolicy = @(),
        [AllowEmptyCollection()] [array] $DisabledDefaultId = @())
    $seenIds = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($item in $Policy) {
        if (-not $seenIds.Add($item.id)) { "duplicate policy id '$($item.id)'" }
        Test-NRPolicyItemError -Item $item
    }
    $defaultIds = @($DefaultPolicy | ForEach-Object { $_.id })
    foreach ($disabledId in $DisabledDefaultId) {
        if ($disabledId -notin $defaultIds) {
            "disabledDefaultIds names unknown default policy '$disabledId'"
        }
    }
}
function Test-NRConditionImplied {
    # Whether the later condition guarantees the earlier one, where
    # decidable without a regex solver. Else not implied: the warning
    # never claims unreachability it cannot prove.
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
    # 'shadow' when the earlier policy always wins, the boolean field
    # name when it covers one side of a split, or $null.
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
function Test-NRBooleanCovered {
    [CmdletBinding()] [OutputType([bool])]
    param([hashtable] $Covered, [string] $Field)
    [bool]($Covered["$Field=True"] -and $Covered["$Field=False"])
}
function Get-NRUnreachablePolicy {
    # Unreachable when an earlier policy always wins, or two split a
    # boolean both ways. A disposition-only policy cannot shadow a
    # later class policy: the class is still decided there.
    [CmdletBinding()] [OutputType([array])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Policy)
    $unreachable = [System.Collections.Generic.List[string]]::new()
    for ($later = 1; $later -lt $Policy.Count; $later++) {
        $coveredBoolean = @{}
        for ($earlier = 0; $earlier -lt $later; $earlier++) {
            if ($Policy[$later]['class'] -and
                -not $Policy[$earlier]['class']) { continue }
            $shadow = Get-NRPolicyShadow -Earlier $Policy[$earlier] `
                -Later $Policy[$later]
            if ($shadow -eq 'shadow') { $unreachable.Add($Policy[$later].id) }
            elseif ($shadow) {
                $coveredBoolean["$shadow=$($Policy[$earlier].match[$shadow])"] = $true
                if (Test-NRBooleanCovered $coveredBoolean $shadow) {
                    $unreachable.Add($Policy[$later].id) }
            }
        }
    }
    @($unreachable | Select-Object -Unique)
}
function Get-NRPolicyAnomaly {
    [CmdletBinding()] param([AllowNull()] [hashtable] $Item,
        [Parameter(Mandatory)] [hashtable] $Rule)
    if (-not $Item) { return }
    @($Item['anomalies']) | Where-Object {
        $_ -and (Test-NRPredicate -Rule $Rule -Match $_.match)
    } | ForEach-Object { $_.name }
}
function Get-NRDisposition {
    # First match: disposition. First class-bearing match: class and
    # anomalies. No match: report/residual. Verdicts carried for explain.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Policy,
        [switch] $Explain)
    $evaluated = [System.Collections.Generic.List[object]]::new()
    $dispositionItem = $null; $classItem = $null
    foreach ($item in $Policy) {
        $matched = Test-NRPredicate -Rule $Rule -Match $item.match
        if ($Explain) {
            $evaluated.Add([pscustomobject]@{ PolicyId = $item.id
                    Matched = $matched; Conditions = @(
                        Get-NRConditionResult -Rule $Rule -Match $item.match) })
        }
        if ($matched -and -not $dispositionItem) { $dispositionItem = $item }
        if ($matched -and -not $classItem -and $item['class']) {
            $classItem = $item }
        if ($dispositionItem -and $classItem) { break }
    }
    New-NRDispositionResult $dispositionItem $classItem $Rule $evaluated
}
function New-NRDispositionResult {
    [CmdletBinding()] param([AllowNull()] [hashtable] $DispositionItem,
        [AllowNull()] [hashtable] $ClassItem,
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [object] $Evaluated)
    $result = [pscustomobject]@{ PolicyId = $null; Disposition = 'report'
        Baseline = $null; Class = 'residual'; ClassPolicyId = $null
        Anomalies = @(Get-NRPolicyAnomaly -Item $ClassItem -Rule $Rule)
        Evaluated = $Evaluated.ToArray() }
    if ($DispositionItem) {
        $result.PolicyId = $DispositionItem.id
        $result.Disposition = $DispositionItem.disposition
        $result.Baseline = $DispositionItem.baseline }
    if ($ClassItem) {
        $result.Class = $ClassItem['class']
        $result.ClassPolicyId = $ClassItem.id }
    $result
}
Export-ModuleMember -Function Read-NRPolicyFile, Get-NRDefaultPolicy,
    Merge-NRPolicy, Test-NRPolicySet, Get-NRUnreachablePolicy, Get-NRDisposition
