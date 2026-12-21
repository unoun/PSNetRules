# Classification policy (spec 2-3): classDefinitions decide class, anomalies,
# identity, garbage, summary, disposition; overrides replace disposition only.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'PSNetRules.Predicate.psm1') -DisableNameChecking
$script:NRDispositions = @('ignore', 'deviation', 'report')
$script:NRBaselines = @('systemDefaults')
$script:NRPolicyLists = @('classDefinitions', 'dispositionOverrides')
$script:NRIdentityTargets = @('name', 'displayName', 'program', 'packageFamilyName', 'groupPackageName')
$script:NRGarbageChecks = @('duplicate', 'deviation', 'serviceExists', 'programExists',
    'ownerExists', 'interfaceExists', 'hnsNetworkExists', 'packageFamilyInstalled',
    'groupPackageInstalled', 'groupVersionMatchesInstalled')
function ConvertTo-NRMatch {
    [CmdletBinding()] [OutputType([hashtable])]
    param([Parameter(Mandatory)] [AllowNull()] [object] $InputObject)
    $match = [ordered]@{}
    if ($null -eq $InputObject) { return $match }
    foreach ($property in $InputObject.PSObject.Properties) {
        $match[$property.Name] = if ($property.Name -eq 'not') {
            ConvertTo-NRMatch -InputObject $property.Value
        } else { $property.Value }
    }
    $match
}
function Get-NRPresentKey {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowNull()] [object] $InputObject)
    if ($null -eq $InputObject) { return @() }
    @($InputObject.PSObject.Properties | ForEach-Object { $_.Name })
}
function ConvertTo-NRAnomaly {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowNull()] [object] $InputObject)
    $present = Get-NRPresentKey $InputObject
    [ordered]@{ name = if ('name' -in $present) { [string]$InputObject.name } else { '' }
        match        = if ('match' -in $present) { ConvertTo-NRMatch -InputObject $InputObject.match } else { [ordered]@{} }
        missingKeys  = @('name', 'match' | Where-Object { $_ -notin $present })
    }
}
function ConvertTo-NRClassSection {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowNull()] [object] $InputObject,
        [Parameter(Mandatory)] [string] $Section)
    $sectionObject = if ($Section -in (Get-NRPresentKey $InputObject)) {
        $InputObject.$Section
    }
    if ($null -eq $sectionObject) {
        return @{ identity = @{ target = 'name' }
            garbage        = @{ deletion = 'candidate'; checks = @() }
            summary        = @{ countDelta = $false }
        }[$Section]
    }
    $value = [ordered]@{}
    foreach ($property in $sectionObject.PSObject.Properties) {
        $value[$property.Name] = if ($property.Name -eq 'checks') {
            , @($property.Value | ForEach-Object { [string]$_ })
        } else { $property.Value }
    }
    $value
}
function ConvertTo-NRPolicyItem {
    # Only a class definition may carry class/anomalies.
    [CmdletBinding()] [OutputType([hashtable])]
    param([Parameter(Mandatory)] [AllowNull()] [object] $InputObject,
        [Parameter(Mandatory)] [string] $List)
    $known = @{ classDefinitions = @('id', 'class', 'match', 'disposition',
            'baseline', 'anomalies', 'identity', 'garbage', 'summary')
        dispositionOverrides     = @('id', 'match', 'disposition', 'baseline')
    }[$List]
    $present = Get-NRPresentKey $InputObject
    $item = [ordered]@{ id = ''; list = $List; class = $null
        baseline = $null; anomalies = @(); disposition = ''
        match       = if ('match' -in $present) { ConvertTo-NRMatch -InputObject $InputObject.match } else { [ordered]@{} }
        unknownKeys = @($present | Where-Object { $_ -notin $known })
        missingKeys = @($known | Where-Object { $_ -notin 'baseline', 'anomalies', 'identity', 'garbage', 'summary' -and $_ -notin $present })
    }
    foreach ($key in 'id', 'disposition', 'class', 'baseline') {
        if ($key -in $present) { $item[$key] = [string]$InputObject.$key }
    }
    foreach ($section in 'identity', 'garbage', 'summary') {
        $item[$section] = ConvertTo-NRClassSection -Section $section -InputObject $InputObject
    }
    if ('anomalies' -in $present) {
        $item['anomalies'] = @($InputObject.anomalies |
                ForEach-Object { ConvertTo-NRAnomaly $_ })
    }
    $item
}
function Read-NRPolicyFile {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
    $parsed = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json
    $known = $script:NRPolicyLists + 'disabledDefaultIds'
    $result = [ordered]@{ unknownKeys = @($parsed.PSObject.Properties | ForEach-Object { $_.Name } |
                Where-Object { $_ -notin $known })
    }
    foreach ($list in $script:NRPolicyLists) {
        $result[$list] = @(if ($parsed.PSObject.Properties[$list]) {
                $parsed.$list | ForEach-Object {
                    ConvertTo-NRPolicyItem -InputObject $_ -List $list }
            })
    }
    $result['disabledDefaultIds'] = @(if ($parsed.PSObject.Properties['disabledDefaultIds']) {
            $parsed.disabledDefaultIds
        })
    [pscustomobject]$result
}
function Get-NRDefaultPolicy {
    [CmdletBinding()] param()
    $parsed = Read-NRPolicyFile (Join-Path $PSScriptRoot 'default-policies.json')
    [ordered]@{ classDefinitions = @($parsed.classDefinitions)
        dispositionOverrides     = @($parsed.dispositionOverrides)
        unknownKeys              = @($parsed.unknownKeys)
    }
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
function Test-NRPolicyKeyError {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Item,
        [Parameter(Mandatory)] [string] $Label)
    foreach ($kind in 'unknownKeys', 'missingKeys') {
        $word = if ($kind -eq 'unknownKeys') { 'unknown key' } else { 'missing required key' }
        foreach ($key in @($Item[$kind])) {
            if ($key) { "$Label '$($Item.id)': $word '$key'" }
        }
    }
}
function Test-NRPolicyItemError {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Item, [Parameter(Mandatory)] [string] $List, [bool] $ClassBaseline = $false)
    $label = if ($List -eq 'dispositionOverrides') { 'disposition override' } else { 'class definition' }
    Test-NRPolicyKeyError -Item $Item -Label $label
    if ($Item.disposition -notin $script:NRDispositions) {
        "$label '$($Item.id)': unknown disposition '$($Item.disposition)'"
    }
    $needsBaseline = $Item.disposition -eq 'deviation' -and ($List -eq 'classDefinitions' -or -not $ClassBaseline)
    if (($Item.baseline -or $needsBaseline) -and $Item.baseline -notin $script:NRBaselines) {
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
    $spec = [ordered]@{ identity = @{ allowed = @('target', 'fallback'); required = @('target') }
        garbage                  = @{ allowed = @('deletion', 'checks'); required = @('deletion', 'checks') }
        summary                  = @{ allowed = @('countDelta'); required = @('countDelta') }
    }
    foreach ($section in $spec.Keys) {
        if (-not $Item[$section]) { continue }
        foreach ($key in @($Item[$section].Keys | Where-Object { $_ -notin $spec[$section].allowed })) {
            "$Label '$($Item.id)': unknown key '$section.$key'"
        }
        foreach ($key in @($spec[$section].required | Where-Object { $_ -notin $Item[$section].Keys })) {
            "$Label '$($Item.id)': missing required key '$section.$key'"
        }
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
        foreach ($key in @($anomaly['missingKeys'])) {
            if ($key) { "$Label '$($Item.id)' anomaly: missing required key '$key'" }
        }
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
    Get-NRDisabledIdError -DefaultPolicy $DefaultPolicy -DisabledDefaultId $DisabledDefaultId
}
function Get-NRDisabledIdError {
    [CmdletBinding()] param([Parameter(Mandatory)] [System.Collections.IDictionary] $DefaultPolicy,
        [AllowEmptyCollection()] [array] $DisabledDefaultId = @())
    $defaultIds = @($script:NRPolicyLists | ForEach-Object {
            @($DefaultPolicy[$_]) | ForEach-Object { $_.id } })
    foreach ($disabledId in $DisabledDefaultId) {
        if ($disabledId -notin $defaultIds) {
            "disabledDefaultIds names unknown default policy '$disabledId'"
        }
    }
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
    $covered = @{}
    for ($earlier = 0; $earlier -lt $Later; $earlier++) {
        $shadow = Get-NRPolicyShadow -Earlier $Item[$earlier] -Later $Item[$Later]
        if ($shadow -eq 'shadow') { return $true }
        if ($shadow) {
            $covered["$shadow=$($Item[$earlier].match[$shadow])"] = $true
            if ($covered["$shadow=True"] -and $covered["$shadow=False"]) {
                return $true
            }
        }
    }
    $false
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
    $result = [pscustomobject]@{ PolicyId = $null; Disposition = 'report'; Baseline = $null
        Class = $classItem['class']; ClassPolicyId = $classItem.id
        Evaluated = $evaluated.ToArray(); Anomalies = @()
        Identity = if ($classItem['identity']) { $classItem['identity'] } else { @{ target = 'name' } }
        Garbage  = if ($classItem['garbage']) { $classItem['garbage'] } else { @{ deletion = 'candidate'; checks = @() } }
        Summary  = if ($classItem['summary']) { $classItem['summary'] } else { @{ countDelta = $false } }
    }
    $result.Anomalies = @(@($classItem['anomalies']) | Where-Object {
            $_ -and (Test-NRPredicate -Rule $Rule -Match $_.match) } |
            ForEach-Object { $_.name })
    $dispositionItem = if ($overrideItem) { $overrideItem } else { $classItem }
    $result.PolicyId = $dispositionItem.id
    $result.Disposition = $dispositionItem.disposition
    $result.Baseline = $dispositionItem.baseline
    if ($overrideItem -and $result.Disposition -eq 'deviation' -and
        -not $result.Baseline -and $classItem) { $result.Baseline = $classItem.baseline }
    $result
}
Export-ModuleMember -Function Read-NRPolicyFile, Get-NRDefaultPolicy, Merge-NRPolicy, Test-NRPolicySet, Get-NRUnreachablePolicy, Get-NRDisposition
