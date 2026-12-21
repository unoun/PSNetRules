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
        Command    = if ($Rule.garbage['deletion'] -eq 'reportOnly') { '' } else { "Remove-NetFirewallRule -Name '$($Rule.name -replace "'", "''")'" }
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
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowEmptyCollection()] $Groups)
    foreach ($entry in $Groups) {
        $group = @($entry.Group)
        if ($group.Count -gt 1) {
            for ($index = 1; $index -lt $group.Count; $index++) {
                if ('duplicate' -notin @($group[$index].garbage['checks'])) { continue }
                Get-NRGarbageItem -Rule $group[$index] -Signal 'exact-duplicate' -Confidence 'high' `
                    -Reason "$(Get-NRDuplicateLabel -Rule $group[$index] -Label 'Deletion candidate')`n$(Get-NRDuplicateLabel -Rule $group[0] -Label 'Duplicate counterpart')`nIdentical in every field except the name"
            }
        }
    }
}
function Get-NRDuplicateLabel {
    [CmdletBinding()] [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Rule, [Parameter(Mandatory)] [string] $Label)
    $parts = @("$Label`: '$($Rule.name)'"
        if ($Rule.displayName) { "  DisplayName: $($Rule.displayName)" }
        if ($Rule.group) { "  Group: $($Rule.group)" })
    $parts -join "`n"
}
function Get-NRSupersededReason {
    [CmdletBinding()] [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Rule, [Parameter(Mandatory)] [array] $Other,
        [Parameter(Mandatory)] [string] $Kind, [Parameter(Mandatory)] [string] $Tail,
        [AllowEmptyCollection()] [array] $Mapping = @())
    $label = @($Other | ForEach-Object { Get-NRDuplicateLabel -Rule $_ -Label "$Kind counterpart" })
    $entry = $Mapping | Where-Object { $_.moniker -eq $Rule.packageFamilyName -and $_.displayName } |
        Select-Object -First 1
    $note = if ($entry) { "`nAppContainer mapping DisplayName: '$($entry.displayName)' for moniker '$($entry.moniker)'" } else { '' }
    "$(Get-NRDuplicateLabel -Rule $Rule -Label 'Deletion candidate')`n$($label -join "`n")$note`n$Tail"
}
function Get-NRSupersededGroup {
    [CmdletBinding()] param([Parameter(Mandatory)] [array] $Group, [AllowEmptyCollection()] [array] $Mapping = @())
    $entries = @($Group | ForEach-Object { @{ rule = $_; version = Get-NRProgramVersion -Rule $_ } })
    $max = ($entries.version | Sort-Object -Descending | Select-Object -First 1)
    # Only a version difference identifies the newer instance.
    if ($max -eq [version]'0.0') {
        $tail = "Template has $($Group.Count) instances with no version to order them"
        foreach ($rule in $Group[1..($Group.Count - 1)]) {
            $other = @($Group | Where-Object name -NE $rule.name)
            Get-NRGarbageItem -Rule $rule -Signal 'superseded-version' -Confidence 'medium' `
                -Reason (Get-NRSupersededReason -Rule $rule -Other $other -Kind 'Duplicate' -Tail $tail -Mapping $Mapping)
        }
        return
    }
    $newest = @($entries | Where-Object version -EQ $max | ForEach-Object { $_.rule })
    $tail = "Template has $($Group.Count) instances"
    foreach ($entry in $entries | Where-Object version -LT $max) {
        Get-NRGarbageItem -Rule $entry.rule -Signal 'superseded-version' -Confidence 'medium' `
            -Reason (Get-NRSupersededReason -Rule $entry.rule -Other $newest -Kind 'Newest' -Tail $tail -Mapping $Mapping)
    }
}
function Get-NRSuperseded {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowEmptyCollection()] $Groups,
        [Parameter(Mandatory)] [hashtable] $ExactNames, [AllowEmptyCollection()] [array] $Mapping = @())
    foreach ($entry in $Groups) {
        $group = @($entry.Group | Where-Object { -not $ExactNames[$_.name] -and
                'duplicate' -in @($_.garbage['checks']) })
        if ($group.Count -gt 1) {
            Get-NRSupersededGroup -Group $group -Mapping $Mapping
        }
    }
}
function Get-NRDuplicateGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowEmptyCollection()] $Rules, [AllowEmptyCollection()] [array] $Mapping = @())
    $exact = @(Get-NRExactDuplicate -Groups @($Rules |
                Group-Object { Get-NRExactKey -Rule $_ }))
    $exactNames = @{}; foreach ($item in $exact) { $exactNames[$item.Name] = $true }
    $exact
    Get-NRSuperseded -ExactNames $exactNames -Mapping $Mapping `
        -Groups @($Rules | Group-Object templateKey)
}
function Get-NRPackageFamilyGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [AllowNull()] [object] $Installed,
        [AllowEmptyCollection()] [array] $AcceptedKey = @(),
        [AllowNull()] [object] $Moniker = $null)
    $checks = @($Rule.garbage['checks'])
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
        $checks = @($rule.garbage['checks'])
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
    @(
        @('programExists', 'program-missing', 'high', { $Rule.program -match '^[A-Za-z]:\\' -and
                -not (& $Check.ProgramExists $Rule.program) },
            { "Program '$($Rule.program)' does not exist" }),
        @('ownerExists', 'owner-missing', 'high', { $Rule.ownerKind -eq 'user' -and
                -not (& $Check.OwnerExists $Rule.owner) },
            { "Owner SID '$($Rule.owner)' does not exist" }),
        @('interfaceExists', 'interface-missing', 'medium', { $Check.InterfaceAlias.Count -gt 0 -and
                -not @($Rule.interfaceAlias -split ',' | ForEach-Object { $_.Trim() } |
                        Where-Object { $_ -eq 'Any' -or $_ -in $Check.InterfaceAlias }) },
            { "Interface '$($Rule.interfaceAlias)' does not exist" }),
        @('hnsNetworkExists', 'hns-network-missing', 'medium', { $Check.HnsNetwork.Count -gt 0 -and
                $Rule.name -match '\{(?<guid>[0-9A-Fa-f-]{36})\}' -and
                $Matches.guid -notin $Check.HnsNetwork },
            { "HNS network $([regex]::Match($Rule.name, '[0-9A-Fa-f-]{36}').Value) does not exist" }),
        @('deviation', 'baseline-deviation', 'low',
            { $Rule.deviation -and $Rule.deviation.EnabledDiffers },
            { 'Enabled differs from SystemDefaults baseline' }),
        @('serviceExists', 'service-missing', 'low', { $Check.Service.Count -gt 0 -and
                $Rule['service'] -and $Rule['service'] -ne 'Any' -and
                $Rule['service'] -notin $Check.Service },
            { "Service '$($Rule['service'])' does not exist" })
    )
}
function Get-NRCheckGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [hashtable] $Check)
    $selected = @($Rule.garbage['checks'])
    foreach ($signal in (Get-NRCheckSignal -Rule $Rule -Check $Check)) {
        if ($signal[0] -in $selected -and (& $signal[3])) {
            Get-NRGarbageItem -Rule $Rule -Signal $signal[1] -Confidence $signal[2] -Reason (& $signal[4])
        }
    }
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
        if ((Get-Variable $pair[0]).Value.Count -eq 0) {
            Set-Variable $pair[0] @($Snapshot[$pair[1]])
        }
    }
    $rules = @($Snapshot['rules'])
    $items = @(
        Get-NRDuplicateGarbage -Rules $rules -Mapping @($Snapshot['appContainerMappings'])
        Get-NRPackageGarbage -Rules $rules -Package @($Snapshot.packages) -AcceptedKey $AcceptedKey `
            -Mapping @($Snapshot['appContainerMappings'])
        foreach ($rule in $rules) {
            Get-NRCheckGarbage -Rule $rule -Check @{
                ProgramExists = $ProgramExists; OwnerExists = $OwnerExists
                InterfaceAlias = $InterfaceAlias; HnsNetwork = $HnsNetwork
                Service = $Service
            }
        }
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
        foreach ($group in $Item | Where-Object { $_.Command } |
                Group-Object Command) {
            $same = @($group.Group); $entry = $same[0]
            if ($entry.PSObject.Properties['Signal']) {
                $confidence = @($same.Confidence | Select-Object -Unique) -join '/'
                $signal = @($same.Signal | Select-Object -Unique) -join ', '
                $reason = @($same.Reason | Select-Object -Unique) -join "`n"
                $lines.Add("# [$confidence] $signal; $($entry.Detail)")
                $lines.Add('#   ' + ($reason -replace "`n", "`n#   "))
            }
            $lines.Add($group.Name)
        }
        $lines -join "`n"
        return
    }
    if (-not $Item.Count) { 'No garbage candidates.'; return }
    $lines = foreach ($entry in $Item) {
        "[$($entry.Confidence)] $($entry.Signal) $($entry.Name) - $($entry.Detail)`n  $($entry.Reason -replace "`n", "`n  ")"
    }
    $lines -join "`n"
}
Export-ModuleMember -Function Get-NRGarbage, Format-NRGarbage
