# Garbage detection (spec 10); ignore does not exempt a rule.
Set-StrictMode -Version Latest
foreach ($moduleName in 'Template', 'Predicate') {
    Import-Module (Join-Path $PSScriptRoot "PSNetRules.$moduleName.psm1") -DisableNameChecking
}
$script:NRVersionInPath = '\\(?<version>\d+(?:\.\d+){2,})\\'
$script:NRResourceVersion = '^@\{[^_]+_(?<version>\d+(?:\.\d+){2,})_'
$script:NRExactExcludedFields = @('Name', 'DisplayName', 'Description')
function Get-NRGarbageDetail {
    # Judging context for a candidate whose Name is a GUID.
    [CmdletBinding()] [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Rule)
    $parts = [System.Collections.Generic.List[string]]::new()
    if ($Rule.displayName -and $Rule.displayName -ne $Rule.name) {
        $parts.Add([string]$Rule.displayName)
    }
    $state = if ($Rule.enabled) { 'enabled' } else { 'disabled' }
    $traffic = @($Rule.direction, $Rule.action, $state, $Rule.protocol, $Rule.localPort) | Where-Object { $_ }
    $parts.Add($traffic -join ' ')
    if ($Rule.group) { $parts.Add("group $($Rule.group)") }
    if ($Rule.program -and $Rule.program -ne 'Any') {
        $parts.Add([string]$Rule.program)
    } elseif ($Rule['packageFamilyName'] -or $Rule['groupPackageName']) {
        $parts.Add("package $(if ($Rule['packageFamilyName']) { $Rule['packageFamilyName'] } else { $Rule['groupPackageName'] })")
    } elseif ($Rule.package) {
        $parts.Add("package $($Rule.package)")
    }
    $parts -join '; '
}
function Get-NRGarbageCheck {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule)
    if ($Rule['garbage']) { @($Rule.garbage['checks']) } else { @() }
}
function Get-NRGarbageItem {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [string] $Signal, [Parameter(Mandatory)] [string] $Confidence,
        [Parameter(Mandatory)] [string] $Reason)
    [pscustomobject]@{
        Name       = $Rule.name
        Class      = $Rule.class
        Signal     = $Signal
        Confidence = $Confidence
        Reason     = $Reason
        Detail     = Get-NRGarbageDetail -Rule $Rule
        Command    = if ($Rule['garbage'] -and $Rule.garbage['deletion'] -eq 'reportOnly') { '' } else { "Remove-NetFirewallRule -Name '$($Rule.name -replace "'", "''")'" }
    }
}
function Get-NRProgramVersion {
    [CmdletBinding()] [OutputType([version])]
    param([Parameter(Mandatory)] [hashtable] $Rule)
    foreach ($text in $Rule.program, $Rule.group) {
        if ($text -match $script:NRVersionInPath -or $text -match $script:NRResourceVersion) {
            [version]$Matches.version
            return
        }
    }
    [version]'0.0'
}
function Get-NRExactKey {
    # Exact-duplicate identity: all fields except name-bearing ones.
    [CmdletBinding()] [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Rule)
    $parts = foreach ($key in $Rule.fields.Keys | Sort-Object) {
        if ($key -notin $script:NRExactExcludedFields) { "$key=$($Rule.fields[$key])" }
    }
    $parts -join "`n"
}
function Get-NRExactDuplicate {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Groups)
    foreach ($key in $Groups.Keys) {
        $group = $Groups[$key]
        if ($group.Count -gt 1) {
            for ($index = 1; $index -lt $group.Count; $index++) {
                if ('duplicate' -notin (Get-NRGarbageCheck -Rule $group[$index])) { continue }
                Get-NRGarbageItem -Rule $group[$index] -Signal 'exact-duplicate' -Confidence 'high' `
                    -Reason "Identical to '$($group[0].name)' in every field except the name"
            }
        }
    }
}
function Get-NRDuplicateLabel {
    [CmdletBinding()] [OutputType([string])] param([Parameter(Mandatory)] [hashtable] $Rule)
    if ($Rule.group) { "'$($Rule.name)' (group $($Rule.group))" } else { "'$($Rule.name)'" }
}
function Get-NRSupersededGroup {
    [CmdletBinding()] param([Parameter(Mandatory)] [array] $Group)
    $entries = @($Group | ForEach-Object { @{ rule = $_; version = Get-NRProgramVersion -Rule $_ } })
    $max = ($entries.version | Sort-Object -Descending | Select-Object -First 1)
    # Only a version difference identifies the newer instance.
    if ($max -eq [version]'0.0') {
        foreach ($rule in $Group[1..($Group.Count - 1)]) {
            $others = @($Group | Where-Object name -NE $rule.name | ForEach-Object { Get-NRDuplicateLabel -Rule $_ })
            Get-NRGarbageItem -Rule $rule -Signal 'superseded-version' -Confidence 'medium' -Reason (
                "Template has $($Group.Count) instances with no version to order them; duplicates: $($others -join ', ')")
        }
        return
    }
    $newest = ($entries | Where-Object version -EQ $max | Select-Object -First 1).rule.name
    $reason = "Template has $($Group.Count) instances; newest is '$newest'"
    foreach ($entry in $entries | Where-Object version -LT $max) {
        Get-NRGarbageItem -Rule $entry.rule -Signal 'superseded-version' -Confidence 'medium' -Reason $reason
    }
}
function Get-NRSuperseded {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Groups,
        [Parameter(Mandatory)] [hashtable] $ExactNames)
    foreach ($key in $Groups.Keys) {
        $group = @($Groups[$key] | Where-Object { -not $ExactNames[$_.name] -and
                'duplicate' -in (Get-NRGarbageCheck -Rule $_) })
        if ($group.Count -gt 1) {
            Get-NRSupersededGroup -Group $group
        }
    }
}
function Get-NRDuplicateGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowEmptyCollection()] $Rules)
    $exact = @(Get-NRExactDuplicate -Groups (Get-NRGroupByKey -Rules $Rules -KeyOf {
                param($Rule) Get-NRExactKey -Rule $Rule }))
    $exactNames = @{}; foreach ($item in $exact) { $exactNames[$item.Name] = $true }
    $exact
    Get-NRSuperseded -ExactNames $exactNames -Groups (Get-NRGroupByKey -Rules $Rules -KeyOf {
            param($Rule) $Rule.templateKey })
}
function Get-NRPackageFamilyGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [AllowNull()] [object] $Installed,
        [AllowEmptyCollection()] [array] $AcceptedKey = @(),
        [AllowNull()] [object] $Moniker = $null)
    $checks = Get-NRGarbageCheck -Rule $Rule
    if ($Installed) {
        # Group carries the version the rule was created for.
        $groupVersion = Get-NRProgramVersion -Rule $Rule
        if ('groupVersionMatchesInstalled' -in $checks -and
            $groupVersion -ne [version]'0.0' -and
            $groupVersion -ne [version]$Installed.version) {
            Get-NRGarbageItem -Rule $Rule -Signal 'group-version-mismatch' -Confidence 'medium' `
                -Reason "Group version $groupVersion differs from installed $($Installed.version)"
        }
        return
    }
    if ('packageFamilyInstalled' -notin $checks) { return }
    $state = if ($null -eq $Moniker) { 'unknown' } elseif ($Moniker) { 'present' } else { 'absent' }
    $note = @{ unknown = ''; present = '; AppContainer moniker present for capture user'
        absent = '; no AppContainer moniker for capture user'
    }[$state]
    $confidence = @{ unknown = @('high', 'low'); present = @('medium', 'medium'); absent = @('high', 'low') }[$state]
    if ($Rule.packageFamilyName -match '_[0-9a-z]{13}$') {
        Get-NRGarbageItem -Rule $Rule -Signal 'package-family-missing' -Confidence $confidence[0] `
            -Reason "Package family '$($Rule.packageFamilyName)' is not installed$note"
        return
    }
    if ($Rule.templateKey -notin $AcceptedKey) {
        $reason = if ($Rule.packageFamilyName) { "'$($Rule.packageFamilyName)' is not a package family name; origin unknown$note" }
        else { 'PackageFamilyName is empty; origin unknown' }
        Get-NRGarbageItem -Rule $Rule -Signal 'package-family-unknown-origin' -Confidence $confidence[1] -Reason $reason
    }
}
function Get-NRGroupPackageGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [AllowNull()] [object] $Installed)
    if (-not $Installed) {
        Get-NRGarbageItem -Rule $Rule -Signal 'package-missing' -Confidence 'high' -Reason "Package '$($Rule['groupPackageName'])' is not installed"
    } elseif ((Get-NRProgramVersion -Rule $Rule) -lt [version]$Installed.version) {
        Get-NRGarbageItem -Rule $Rule -Signal 'package-version-old' -Confidence 'medium' -Reason "Resource reference is older than installed $($Installed.version)"
    }
}
function Get-NRPackageGarbage {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Package,
        [AllowEmptyCollection()] [array] $AcceptedKey = @(), [AllowEmptyCollection()] [array] $Mapping = @()
    )
    if ($Package.Count -eq 0) { return }
    $families = @{}; $names = @{}; $monikers = @{}
    foreach ($item in $Mapping) { $monikers[([string]$item.moniker).ToLowerInvariant()] = $true }
    foreach ($item in $Package) {
        $families[([string]$item.familyName).ToLowerInvariant()] = $item
        $names[([string]$item.name).ToLowerInvariant()] = $item
    }
    foreach ($rule in @($Rules)) {
        $checks = Get-NRGarbageCheck -Rule $rule
        $moniker = if ($Mapping.Count -eq 0 -or -not $rule.packageFamilyName) { $null } else { [bool]$monikers[$rule.packageFamilyName.ToLowerInvariant()] }
        Get-NRPackageFamilyGarbage -Rule $rule -AcceptedKey $AcceptedKey -Moniker $moniker `
            -Installed $families[([string]$rule.packageFamilyName).ToLowerInvariant()]
        if ('groupPackageInstalled' -in $checks) {
            Get-NRGroupPackageGarbage -Rule $rule -Installed $names[([string]$rule.groupPackageName).ToLowerInvariant()]
        }
    }
}
function Get-NRCheckSignal {
    # Existence/deviation primitives; which run is garbage-check data.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [hashtable] $Check)
    $signals = [System.Collections.Generic.List[object]]::new()
    $signals.Add(@('programExists', 'program-missing', 'high', { $Rule.program -match '^[A-Za-z]:\\' -and
                -not (& $Check.ProgramExists $Rule.program) },
            { "Program '$($Rule.program)' does not exist" }))
    $signals.Add(@('ownerExists', 'owner-missing', 'high', { $Rule.ownerKind -eq 'user' -and
                -not (& $Check.OwnerExists $Rule.owner) },
            { "Owner SID '$($Rule.owner)' does not exist" }))
    $signals.Add(@('interfaceExists', 'interface-missing', 'medium', { $Check.InterfaceAlias.Count -gt 0 -and
                -not @($Rule.interfaceAlias -split ',' | ForEach-Object { $_.Trim() } |
                        Where-Object { $_ -eq 'Any' -or $_ -in $Check.InterfaceAlias }) },
            { "Interface '$($Rule.interfaceAlias)' does not exist" }))
    $signals.Add(@('hnsNetworkExists', 'hns-network-missing', 'medium', { $Check.HnsNetwork.Count -gt 0 -and
                $Rule.name -match '\{(?<guid>[0-9A-Fa-f-]{36})\}' -and
                $Matches.guid -notin $Check.HnsNetwork },
            { "HNS network $([regex]::Match($Rule.name, '[0-9A-Fa-f-]{36}').Value) does not exist" }))
    $signals.Add(@('deviation', 'baseline-deviation', 'low',
            { $Rule.deviation -and $Rule.deviation.EnabledDiffers },
            { 'Enabled differs from SystemDefaults baseline' }))
    $signals.Add(@('serviceExists', 'service-missing', 'low', { $Check.Service.Count -gt 0 -and
                $Rule['service'] -and $Rule['service'] -ne 'Any' -and
                $Rule['service'] -notin $Check.Service },
            { "Service '$($Rule['service'])' does not exist" }))
    $signals
}
function Get-NRCheckGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [hashtable] $Check)
    $selected = Get-NRGarbageCheck -Rule $Rule
    foreach ($signal in (Get-NRCheckSignal -Rule $Rule -Check $Check)) {
        if ($signal[0] -in $selected -and (& $signal[3])) {
            Get-NRGarbageItem -Rule $Rule -Signal $signal[1] -Confidence $signal[2] -Reason (& $signal[4])
        }
    }
}
function Get-NRProgramGarbage {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [scriptblock] $ProgramExists,
        [Parameter(Mandatory)] [scriptblock] $OwnerExists,
        [AllowEmptyCollection()] [array] $InterfaceAlias = @(),
        [AllowEmptyCollection()] [array] $Service = @(),
        [AllowEmptyCollection()] [array] $HnsNetwork = @())
    $check = @{ ProgramExists = $ProgramExists; OwnerExists = $OwnerExists
        InterfaceAlias = $InterfaceAlias; HnsNetwork = $HnsNetwork; Service = $Service
    }
    foreach ($rule in @($Rules)) { Get-NRCheckGarbage -Rule $rule -Check $check }
}
function Get-NRGarbage {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Snapshot,
        [scriptblock] $ProgramExists = {
            param($Path) Test-Path -LiteralPath ([Environment]::ExpandEnvironmentVariables($Path))
        },
        [scriptblock] $OwnerExists = {
            param($Sid)
            try {
                $null = ([System.Security.Principal.SecurityIdentifier]$Sid).Translate(
                    [System.Security.Principal.NTAccount])
                $true
            } catch { $false }
        },
        [AllowEmptyCollection()] [array] $InterfaceAlias = @(),
        [AllowEmptyCollection()] [array] $Service = @(),
        [AllowEmptyCollection()] [array] $HnsNetwork = @(),
        [hashtable] $Match = @{},
        [AllowEmptyCollection()] [array] $AcceptedKey = @()
    )
    # Snapshot inventories unless overridden; empty means unknown.
    foreach ($pair in @(@('InterfaceAlias', 'interfaces'),
            @('Service', 'services'), @('HnsNetwork', 'hnsNetworks'))) {
        if ((Get-Variable $pair[0]).Value.Count -eq 0 -and
            $Snapshot.ContainsKey($pair[1])) {
            Set-Variable $pair[0] @($Snapshot[$pair[1]])
        }
    }
    $rules = @($Snapshot['rules'])
    $items = @(
        Get-NRDuplicateGarbage -Rules $rules
        Get-NRPackageGarbage -Rules $rules -Package @($Snapshot.packages) -AcceptedKey $AcceptedKey `
            -Mapping @(if ($Snapshot.ContainsKey('appContainerMappings')) { $Snapshot.appContainerMappings })
        Get-NRProgramGarbage -Rules $rules -ProgramExists $ProgramExists -OwnerExists $OwnerExists -InterfaceAlias $InterfaceAlias `
            -Service $Service -HnsNetwork $HnsNetwork
    )
    # Filter after detection so duplicates keep full context.
    $byName = @{}
    foreach ($rule in $rules) { $byName[$rule.name] = $rule }
    @($items | Where-Object {
            Test-NRPredicate -Rule $byName[$_.Name] -Match $Match
        })
}
function Format-NRGarbage {
    [CmdletBinding()] [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Item,
        [switch] $Commands
    )
    if ($Commands) {
        # Emit each command once, aggregating its signals/reasons.
        $lines = [System.Collections.Generic.List[string]]::new()
        $seen = @{}
        foreach ($entry in $Item) {
            if (-not $entry.Command -or $seen[$entry.Command]) { continue }
            $seen[$entry.Command] = $true
            $same = @($Item | Where-Object { $_.Command -eq $entry.Command })
            if ($entry.PSObject.Properties['Signal']) {
                $confidence = @($same.Confidence | Select-Object -Unique) -join '/'
                $signal = @($same.Signal | Select-Object -Unique) -join ', '
                $reason = @($same.Reason | Select-Object -Unique) -join '; '
                $lines.Add("# [$confidence] $signal; $($entry.Detail); $reason")
            }
            $lines.Add($entry.Command)
        }
        $lines -join "`n"
        return
    }
    if ($Item.Count -eq 0) { 'No garbage candidates.'; return }
    $lines = foreach ($entry in $Item) {
        "[$($entry.Confidence)] $($entry.Signal) $($entry.Name) - $($entry.Detail)`n  $($entry.Reason)"
    }
    $lines -join "`n"
}
Export-ModuleMember -Function Get-NRGarbage, Format-NRGarbage
