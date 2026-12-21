# Classification policy (spec 2-3): classDefinitions decide class, anomalies,
# identity, garbage, summary, disposition; overrides replace disposition only.
Set-StrictMode -Version Latest
foreach ($moduleName in 'Config', 'Predicate') {
    Import-Module (Join-Path $PSScriptRoot "PSNetRules.$moduleName.psm1") -DisableNameChecking
}
$script:NRDispositions = @('ignore', 'deviation', 'report')
# Class-section defaults; their keys are also each section's required keys.
$script:NRSectionDefault = [ordered]@{ identity = @{ target = 'name' }
    garbage                                     = @{ deletion = 'candidate'; checks = @() }
    summary                                     = @{ countDelta = $false }
}
$script:NRPolicyLists = @('classDefinitions', 'dispositionOverrides')
$script:NRIdentityTargets = @('name', 'displayName', 'program', 'packageFamilyName', 'groupPackageName')
$script:NRGarbageChecks = @('duplicate', 'deviation', 'serviceExists', 'programExists',
    'ownerExists', 'interfaceExists', 'hnsNetworkExists', 'packageFamilyInstalled',
    'groupPackageInstalled', 'groupVersionMatchesInstalled')
function ConvertTo-NRDictionary {
    [CmdletBinding()] param([AllowNull()] [object] $InputObject)
    if ($InputObject -is [System.Collections.IDictionary]) { $InputObject }
    else { [ordered]@{} }
}
function Get-NRPresentKey {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Item)
    if ($Item.Contains('presentKeys')) { @($Item['presentKeys']) }
    else { @($Item.Keys) }
}
function ConvertTo-NRClassSection {
    # Non-object section becomes empty (validation reports missing keys).
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Source,
        [Parameter(Mandatory)] [string] $Section)
    $value = $Source[$Section]
    if ($value -is [System.Collections.IDictionary]) {
        if ($Section -eq 'garbage' -and $value.Contains('checks')) {
            $value['checks'] = @($value['checks'] |
                    ForEach-Object { [string]$_ })
        }
        return $value
    }
    if ($Source.Contains($Section) -and $null -ne $value) {
        return [ordered]@{}
    }
    $script:NRSectionDefault[$Section].Clone()
}
function ConvertTo-NRPolicyItem {
    # Normalize one JSON item (already a hashtable) for evaluation.
    # presentKeys preserves the file's keys so validation can still
    # report unknown and missing keys after defaults are filled in.
    # Only a class definition may carry class/anomalies.
    [CmdletBinding()] [OutputType([hashtable])]
    param([AllowNull()] [object] $InputObject,
        [Parameter(Mandatory)] [string] $List)
    $source = ConvertTo-NRDictionary $InputObject
    $item = [ordered]@{ id = ''; list = $List; class = $null
        baseline = $null; anomalies = @(); disposition = ''
        presentKeys = @($source.Keys)
        match       = ConvertTo-NRDictionary $source['match']
    }
    foreach ($key in 'id', 'disposition', 'class', 'baseline') {
        if ($source.Contains($key)) { $item[$key] = [string]$source[$key] }
    }
    foreach ($section in $script:NRSectionDefault.Keys) {
        $item[$section] = ConvertTo-NRClassSection $source $section
    }
    if ($source.Contains('anomalies')) {
        $item['anomalies'] = @($source['anomalies'] | ForEach-Object {
                $anomaly = ConvertTo-NRDictionary $_
                [ordered]@{ name = [string]$anomaly['name']
                    presentKeys  = @($anomaly.Keys)
                    match        = ConvertTo-NRDictionary $anomaly['match']
                }
            })
    }
    $item
}
function Read-NRPolicyFile {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path, [switch] $Optional)
    $parsed = Read-NRJsonFile -Path $Path -Optional:$Optional
    $source = ConvertTo-NRDictionary $parsed
    $known = $script:NRPolicyLists + 'disabledDefaultIds'
    $result = [ordered]@{
        unknownKeys = @($source.Keys | Where-Object { $_ -notin $known })
    }
    foreach ($list in $script:NRPolicyLists) {
        $result[$list] = @(if ($source.Contains($list)) {
                $source[$list] | ForEach-Object {
                    ConvertTo-NRPolicyItem $_ $list }
            })
    }
    $result['disabledDefaultIds'] = @(if ($source.Contains('disabledDefaultIds')) {
            $source['disabledDefaultIds']
        })
    $result
}
function Get-NRDefaultPolicy {
    [CmdletBinding()] param()
    Read-NRPolicyFile (Join-Path $PSScriptRoot 'default-policies.json')
}
function Merge-NRPolicy {
    # Per list: user items first; same-list id replacement or disabled id drops a default.
    [CmdletBinding()] param([Parameter(Mandatory)] [System.Collections.IDictionary] $UserPolicy,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $DefaultPolicy,
        [AllowEmptyCollection()] [array] $DisabledDefaultId = @())
    $merged = [ordered]@{ unknownKeys = @($UserPolicy['unknownKeys'] | Where-Object { $_ }) }
    foreach ($list in $script:NRPolicyLists) {
        $userItem = @($UserPolicy[$list])
        $userIds = @($userItem | ForEach-Object { $_.id })
        $merged[$list] = @($userItem) + @(@($DefaultPolicy[$list]) | Where-Object {
                $_.id -notin $userIds -and $_.id -notin $DisabledDefaultId })
    }
    $merged
}
function Test-NRPolicyMatchSpec {
    # Predicate errors for a match. Class is policy output, not a match input.
    [CmdletBinding()] param([Parameter(Mandatory)] [System.Collections.IDictionary] $Match)
    if ($Match.Contains('class')) { "'class' cannot be used in a policy match" }
    if ($Match['not'] -is [System.Collections.IDictionary]) { Test-NRPolicyMatchSpec -Match $Match['not'] }
    Test-NRPredicateSpec -Match $Match
}
function Test-NRKeyError {
    # Unknown/missing key errors; no Known set skips the unknown check.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [string] $Label,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Present,
        [AllowEmptyCollection()] [array] $Known = @(),
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Required,
        [string] $KeyPrefix = ''
    )
    if ($Known.Count -gt 0) {
        foreach ($key in @($Present | Where-Object { $_ -notin $Known })) {
            "$Label`: unknown key '$KeyPrefix$key'"
        }
    }
    foreach ($key in @($Required | Where-Object { $_ -notin $Present })) {
        "$Label`: missing required key '$KeyPrefix$key'"
    }
}
function Test-NRPolicyKeyError {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Item,
        [Parameter(Mandatory)] [string] $List,
        [Parameter(Mandatory)] [string] $Label)
    $known = @{ classDefinitions = @('id', 'class', 'match', 'disposition',
            'baseline', 'anomalies', 'identity', 'garbage', 'summary')
        dispositionOverrides     = @('id', 'match', 'disposition', 'baseline')
    }[$List]
    $required = if ($List -eq 'classDefinitions') {
        'id', 'class', 'match', 'disposition'
    } else { 'id', 'match', 'disposition' }
    Test-NRKeyError -Label "$Label '$($Item.id)'" -Known $known `
        -Present @(Get-NRPresentKey $Item) -Required $required
}
function Test-NRPolicyItemError {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Item, [Parameter(Mandatory)] [string] $List, [bool] $ClassBaseline = $false)
    $label = if ($List -eq 'dispositionOverrides') { 'disposition override' } else { 'class definition' }
    Test-NRPolicyKeyError -Item $Item -List $List -Label $label
    if ($Item.disposition -notin $script:NRDispositions) {
        "$label '$($Item.id)': unknown disposition '$($Item.disposition)'"
    }
    $needsBaseline = $Item.disposition -eq 'deviation' -and ($List -eq 'classDefinitions' -or -not $ClassBaseline)
    if (($Item.baseline -or $needsBaseline) -and $Item.baseline -ne 'systemDefaults') {
        "$label '$($Item.id)': unsupported baseline '$($Item.baseline)'"
    }
    if ($List -eq 'classDefinitions' -and -not $Item['class']) {
        "$label '$($Item.id)': class must not be empty"
    }
    foreach ($specError in Test-NRPolicyMatchSpec -Match $Item.match) {
        "$label '$($Item.id)': $specError"
    }
    if ($List -eq 'classDefinitions') { Test-NRClassSectionError -Item $Item -Label $label }
    Test-NRAnomalyError -Item $Item -Label $label
}
function Test-NRClassSectionKeyError {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Item,
        [Parameter(Mandatory)] [string] $Label)
    foreach ($section in $script:NRSectionDefault.Keys) {
        if (-not $Item[$section]) { continue }
        $required = @($script:NRSectionDefault[$section].Keys)
        $known = if ($section -eq 'identity') { $required + 'fallback' }
        else { $required }
        Test-NRKeyError -Label "$Label '$($Item.id)'" -Known $known `
            -Present @($Item[$section].Keys) -Required $required `
            -KeyPrefix "$section."
    }
}
function Test-NRClassSectionError {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Item,
        [Parameter(Mandatory)] [string] $Label)
    Test-NRClassSectionKeyError -Item $Item -Label $Label
    $vocab = @(@('identity', 'target', $script:NRIdentityTargets, $true),
        @('identity', 'fallback', $script:NRIdentityTargets, $false),
        @('garbage', 'deletion', @('candidate', 'reportOnly'), $true))
    foreach ($entry in $vocab) {
        $value = if ($Item[$entry[0]]) { $Item[$entry[0]][$entry[1]] }
        if ($Item[$entry[0]] -and ($entry[3] -or $value) -and $value -notin $entry[2]) {
            "$Label '$($Item.id)': unknown $($entry[0]) $($entry[1]) '$value'"
        }
    }
    $checks = if ($Item['garbage']) { @($Item['garbage']['checks']) } else { @() }
    foreach ($check in @($checks | Where-Object { $_ -and $_ -notin $script:NRGarbageChecks })) {
        "$Label '$($Item.id)': unknown garbage check '$check'"
    }
    if ($Item['summary'] -and $Item['summary']['countDelta'] -isnot [bool]) {
        "$Label '$($Item.id)': summary countDelta must be true or false"
    }
}
function Test-NRAnomalyError {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Item, [Parameter(Mandatory)] [string] $Label)
    $names = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($anomaly in @($Item['anomalies'])) {
        if (-not $anomaly) { continue }
        Test-NRKeyError -Label "$Label '$($Item.id)' anomaly" `
            -Present @(Get-NRPresentKey $anomaly) -Required @('name', 'match')
        if (-not $anomaly.name -or -not $names.Add($anomaly.name)) {
            "$Label '$($Item.id)': anomaly names must be unique and non-empty"
        }
        foreach ($specError in Test-NRPolicyMatchSpec -Match $anomaly.match) {
            "$Label '$($Item.id)' anomaly '$($anomaly.name)': $specError"
        }
    }
}
function Test-NRPolicySet {
    # Validation errors; empty means valid.
    [CmdletBinding()] param([Parameter(Mandatory)] [System.Collections.IDictionary] $Policy,
        [System.Collections.IDictionary] $DefaultPolicy = @{ classDefinitions = @(); dispositionOverrides = @() },
        [AllowEmptyCollection()] [array] $DisabledDefaultId = @())
    foreach ($key in @($Policy['unknownKeys'])) {
        if ($key) { "unknown policy key '$key'" }
    }
    $seenIds = [System.Collections.Generic.HashSet[string]]::new()
    $classBaseline = @($Policy['classDefinitions'] | Where-Object baseline).Count -gt 0
    foreach ($list in $script:NRPolicyLists) {
        foreach ($item in @($Policy[$list])) {
            if (-not $seenIds.Add($item.id)) { "duplicate policy id '$($item.id)'" }
            Test-NRPolicyItemError -Item $item -List $list -ClassBaseline $classBaseline
        }
    }
    if (-not @($Policy['classDefinitions'] | Where-Object {
                $_.match -is [System.Collections.IDictionary] -and $_.match.Count -eq 0 })) {
        'classDefinitions must include a catch-all definition (empty match) so every rule can be classified'
    }
    Get-NRDisabledIdError -DefaultPolicy $DefaultPolicy `
        -DisabledDefaultId $DisabledDefaultId
}
function Get-NRDisabledIdError {
    [CmdletBinding()] param([Parameter(Mandatory)] [System.Collections.IDictionary] $DefaultPolicy,
        [AllowEmptyCollection()] [array] $DisabledDefaultId = @())
    $defaultIds = @($script:NRPolicyLists | ForEach-Object {
            @($DefaultPolicy[$_]) | ForEach-Object { $_.id } })
    @($DisabledDefaultId | Where-Object { $_ -notin $defaultIds }) |
        ForEach-Object { "disabledDefaultIds names unknown default policy '$_'" }
}
function Get-NRPolicyShadow {
    # 'shadow' when the earlier item always wins, a boolean field name, or $null.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Earlier,
        [Parameter(Mandatory)] [hashtable] $Later)
    $splitField = $null
    foreach ($field in $Earlier.match.Keys) {
        $laterValue = $Later.match[$field]
        # Only exact condition equality proves implication.
        if ($Earlier.match[$field] -eq $laterValue) { continue }
        if ($null -eq $laterValue -and $Earlier.match[$field] -is [bool] -and
            -not $splitField) { $splitField = $field; continue }
        return $null
    }
    if ($splitField) { $splitField } else { 'shadow' }
}
function Test-NRItemUnreachable {
    [CmdletBinding()] [OutputType([bool])] param([Parameter(Mandatory)] [array] $Item, [Parameter(Mandatory)] [int] $Later)
    $covered = [System.Collections.Generic.HashSet[string]]::new()
    for ($earlier = 0; $earlier -lt $Later; $earlier++) {
        $shadow = Get-NRPolicyShadow -Earlier $Item[$earlier] -Later $Item[$Later]
        if ($shadow -eq 'shadow') { return $true }
        if ($shadow) {
            [void]$covered.Add("$shadow=$($Item[$earlier].match[$shadow])")
        }
    }
    # A boolean split both ways covers the later item as well.
    @($covered | Group-Object { ($_ -split '=')[0] } |
            Where-Object Count -EQ 2).Count -gt 0
}
function Get-NRUnreachablePolicy {
    # Unreachable within its own list when an earlier item always wins, or two
    # split a boolean both ways. The lists never shadow each other.
    [CmdletBinding()] [OutputType([array])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Policy)
    $unreachable = [System.Collections.Generic.List[string]]::new()
    foreach ($list in $script:NRPolicyLists) {
        $items = @($Policy[$list])
        for ($later = 1; $later -lt $items.Count; $later++) {
            if (Test-NRItemUnreachable -Item $items -Later $later) {
                $unreachable.Add($items[$later].id)
            }
        }
    }
    @($unreachable | Select-Object -Unique)
}
function Find-NRPolicyMatch {
    # First matching item in one list, or $null; explain verdicts carry the list.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [AllowEmptyCollection()] [array] $Item = @(),
        [Parameter(Mandatory)] [string] $List,
        [Parameter(Mandatory)] [object] $Evaluated, [switch] $Explain)
    foreach ($item in $Item) {
        $matched = Test-NRPredicate -Rule $Rule -Match $item.match
        if ($Explain) {
            $Evaluated.Add([pscustomobject]@{ List = $List; PolicyId = $item.id
                    Matched = $matched; Conditions = @(
                        Get-NRConditionResult -Rule $Rule -Match $item.match)
                })
        }
        if ($matched) { return $item }
    }
    $null
}
function Get-NRDisposition {
    # First class definition decides class/anomalies/identity/garbage/
    # summary/disposition; override replaces disposition only. No match
    # is an error: policy needs a catch-all definition.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Policy, [switch] $Explain)
    $evaluated = [System.Collections.Generic.List[object]]::new()
    $classItem = Find-NRPolicyMatch -Rule $Rule -Explain:$Explain -Evaluated $evaluated -Item @($Policy['classDefinitions']) -List 'classDefinitions'
    $overrideItem = Find-NRPolicyMatch -Rule $Rule -Explain:$Explain -Evaluated $evaluated -Item @($Policy['dispositionOverrides']) -List 'dispositionOverrides'
    if (-not $classItem) {
        throw "No class definition matches rule '$($Rule.name)'; policy needs a catch-all class definition (empty match)"
    }
    $dispositionItem = if ($overrideItem) { $overrideItem } else { $classItem }
    $baseline = $dispositionItem.baseline
    if ($dispositionItem.disposition -eq 'deviation' -and -not $baseline) {
        $baseline = $classItem.baseline
    }
    $result = [pscustomobject]@{ PolicyId = $dispositionItem.id
        Disposition = $dispositionItem.disposition; Baseline = $baseline
        Class = $classItem['class']; ClassPolicyId = $classItem.id
        Evaluated                         = $evaluated.ToArray()
        Anomalies                         = @(@($classItem['anomalies']) | Where-Object {
                $_ -and (Test-NRPredicate -Rule $Rule -Match $_.match) } |
                ForEach-Object { $_.name })
        Identity = $classItem['identity']; Garbage = $classItem['garbage']
        Summary                           = $classItem['summary']
    }
    foreach ($section in $script:NRSectionDefault.Keys) {
        $property = $section.Substring(0, 1).ToUpperInvariant() +
        $section.Substring(1)
        if (-not $result.$property) {
            $result.$property = $script:NRSectionDefault[$section].Clone()
        }
    }
    $result
}
Export-ModuleMember -Function Read-NRPolicyFile, Get-NRDefaultPolicy, Merge-NRPolicy, Test-NRPolicySet, Get-NRUnreachablePolicy, Get-NRDisposition
