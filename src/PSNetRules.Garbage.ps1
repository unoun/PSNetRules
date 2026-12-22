# Garbage detection (spec 10); ignore does not exempt a rule.
$script:NRVersionInPath = '\\(?<version>\d+(?:\.\d+){2,})\\'
$script:NRResourceVersion = '^@\{[^_]+_(?<version>\d+(?:\.\d+){2,})_'
$script:NRExactExcludedFields = @('Name', 'DisplayName', 'Description')
function Get-NRGarbageItem {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [string] $Signal, [Parameter(Mandatory)] [string] $Confidence,
        [Parameter(Mandatory)] [string] $Reason, [AllowNull()] $CommandOverride = $null)
    # Judging context for a candidate whose Name is a GUID.
    $parts = [System.Collections.Generic.List[string]]::new()
    if ($Rule.displayName -and $Rule.displayName -ne $Rule.name) {
        $parts.Add([string]$Rule.displayName)
    }
    $state = if ($Rule.enabled) { 'enabled' } else { 'disabled' }
    $traffic = @($Rule.direction, $Rule.action, $state, $Rule.protocol, $Rule.localPort) | Where-Object { $_ }
    $parts.Add($traffic -join ' ')
    if ($Rule.group) { $parts.Add("group $($Rule.group)") }
    $package = @($Rule['packageFamilyName'], $Rule['groupPackageName'],
        $Rule.package) | Where-Object { $_ } | Select-Object -First 1
    if ($Rule.program -and $Rule.program -ne 'Any') {
        $parts.Add([string]$Rule.program)
    } elseif ($package) { $parts.Add("package $package") }
    $declaration = if ($Signal -eq 'baseline-deviation') {
        [ordered]@{ kind = 'deviation'; policy = $Rule['policyId']; name = $Rule.name; enabled = $Rule.enabled }
    } else {
        [ordered]@{ kind = 'accepted'; templateKey = $Rule.templateKey; signal = $Signal }
    }
    [pscustomobject]@{
        Name        = $Rule.name
        Class       = $Rule.class
        Signal      = $Signal
        Confidence  = $Confidence
        Reason      = $Reason
        Detail      = $parts -join '; '
        Command     = if ($Rule.garbage['deletion'] -eq 'reportOnly') { '' } elseif ($null -ne $CommandOverride) { $CommandOverride } else { "Remove-NetFirewallRule -Name '$($Rule.name -replace "'", "''")'" }
        Declaration = [pscustomobject]$declaration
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
    param([Parameter(Mandatory)] [array] $Label, [Parameter(Mandatory)] [string] $Tail,
        [AllowEmptyCollection()] [array] $Mapping = @(), [AllowEmptyCollection()] [array] $Family = @())
    $note = @(foreach ($family in $Family | Where-Object { $_ } | Select-Object -Unique) {
            $entry = $Mapping | Where-Object { $_.moniker -eq $family -and $_.displayName } |
                Select-Object -First 1
            if ($entry) { "AppContainer mapping DisplayName: '$($entry.displayName)' for moniker '$($entry.moniker)'" }
        })
    (@($Label) + $note + $Tail) -join "`n"
}
function Get-NRUnorderedDuplicate {
    # No version orders the instances, so report every instance and keep
    # every deletion command commented for the user to choose.
    [CmdletBinding()] param([Parameter(Mandatory)] [array] $Group, [AllowEmptyCollection()] [array] $Mapping = @())
    $label = @($Group | ForEach-Object { Get-NRDuplicateLabel -Rule $_ -Label 'Duplicate instance' })
    $deletable = @($Group | Where-Object { $_.garbage['deletion'] -ne 'reportOnly' })
    $command = @($deletable | ForEach-Object { "# Remove-NetFirewallRule -Name '$($_.name -replace "'", "''")'" }) -join "`n"
    $instruction = if ($deletable.Count -eq $Group.Count) { "Choose 1 instance to keep; in garbage -Commands, uncomment exactly $($Group.Count - 1) deletion command$(if ($Group.Count -gt 2) { 's' })." } else { "ReportOnly instances have no deletion command$(if ($deletable.Count) { '; in garbage -Commands, uncomment deletion commands only for instances to remove' })." }
    $tail = "Template has $($Group.Count) instances with no version to order them. $instruction"
    $reason = Get-NRSupersededReason -Label $label -Tail $tail -Mapping $Mapping -Family @($Group.packageFamilyName)
    foreach ($rule in $Group) {
        Get-NRGarbageItem -Rule $rule -Signal 'superseded-version' -Confidence 'medium' -Reason $reason -CommandOverride $command
    }
}
function Get-NRSupersededGroup {
    [CmdletBinding()] param([Parameter(Mandatory)] [array] $Group, [AllowEmptyCollection()] [array] $Mapping = @())
    $entries = @($Group | ForEach-Object { @{ rule = $_; version = Get-NRProgramVersion -Rule $_ } })
    $max = ($entries.version | Sort-Object -Descending | Select-Object -First 1)
    # Only a version difference identifies the newer instance.
    if ($max -eq [version]'0.0') { Get-NRUnorderedDuplicate -Group $Group -Mapping $Mapping; return }
    $newest = @($entries | Where-Object version -EQ $max | ForEach-Object { $_.rule })
    $tail = "Template has $($Group.Count) instances"
    foreach ($entry in $entries | Where-Object version -LT $max) {
        $label = @(Get-NRDuplicateLabel -Rule $entry.rule -Label 'Deletion candidate') + @($newest | ForEach-Object { Get-NRDuplicateLabel -Rule $_ -Label 'Newest counterpart' })
        Get-NRGarbageItem -Rule $entry.rule -Signal 'superseded-version' -Confidence 'medium' `
            -Reason (Get-NRSupersededReason -Label $label -Tail $tail -Mapping $Mapping -Family @($entry.rule.packageFamilyName))
    }
}
function Get-NRDuplicateGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowEmptyCollection()] $Rules, [AllowEmptyCollection()] [array] $Mapping = @())
    $exact = @(foreach ($entry in $Rules |
                Group-Object { Get-NRExactKey -Rule $_ }) {
            $group = @($entry.Group)
            for ($index = 1; $index -lt $group.Count; $index++) {
                if ('duplicate' -notin @($group[$index].garbage['checks'])) { continue }
                Get-NRGarbageItem -Rule $group[$index] -Signal 'exact-duplicate' -Confidence 'high' `
                    -Reason "$(Get-NRDuplicateLabel -Rule $group[$index] -Label 'Deletion candidate')`n$(Get-NRDuplicateLabel -Rule $group[0] -Label 'Duplicate counterpart')`nIdentical in every field except the name"
            }
        })
    $exactNames = @{}; foreach ($item in $exact) { $exactNames[$item.Name] = $true }
    $exact
    foreach ($entry in $Rules | Group-Object templateKey) {
        $group = @($entry.Group | Where-Object { -not $exactNames[$_.name] -and
                'duplicate' -in @($_.garbage['checks']) })
        if ($group.Count -gt 1) {
            Get-NRSupersededGroup -Group $group -Mapping $Mapping
        }
    }
}
function Get-NRPackageFamilyGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [AllowNull()] [object] $Installed,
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
    $monikerInfo = @{ unknown = @('', 'high', 'low')
        present               = @('; AppContainer moniker present for capture user', 'medium', 'medium')
        absent                = @('; no AppContainer moniker for capture user', 'high', 'low')
    }[$state]
    $note = $monikerInfo[0]; $confidence = $monikerInfo[1..2]
    if ($Rule.packageFamilyName -match '_[0-9a-z]{13}$') {
        Get-NRGarbageItem -Rule $Rule -Signal 'package-family-missing' -Confidence $confidence[0] `
            -Reason "Package family '$($Rule.packageFamilyName)' is not installed$note"
        return
    }
    $reason = if ($Rule.packageFamilyName) { "'$($Rule.packageFamilyName)' is not a package family name; origin unknown$note" }
    else { 'PackageFamilyName is empty; origin unknown' }
    Get-NRGarbageItem -Rule $Rule -Signal 'package-family-unknown-origin' -Confidence $confidence[1] -Reason $reason
}
function Get-NRPackageGarbage {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Package,
        [AllowEmptyCollection()] [array] $Mapping = @()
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
        Get-NRPackageFamilyGarbage -Rule $rule -Moniker $moniker `
            -Installed $families[([string]$rule.packageFamilyName).ToLowerInvariant()]
        if ('groupPackageInstalled' -in $checks) {
            $installed = $names[([string]$rule.groupPackageName).ToLowerInvariant()]
            if (-not $installed) {
                Get-NRGarbageItem -Rule $rule -Signal 'package-missing' -Confidence 'high' -Reason "Package '$($rule['groupPackageName'])' is not installed"
            } elseif ((Get-NRProgramVersion -Rule $rule) -lt [version]$installed.version) {
                Get-NRGarbageItem -Rule $rule -Signal 'package-version-old' -Confidence 'medium' -Reason "Resource reference is older than installed $($installed.version)"
            }
        }
    }
}
# Existence/deviation primitives; which run is garbage-check data.
$script:NRCheckSignal = @(
    @('programExists', 'program-missing', 'high', { param($Rule, $Check) $Rule.program -match '^[A-Za-z]:\\' -and
            -not (& $Check.ProgramExists $Rule.program) },
        { param($Rule) "Program '$($Rule.program)' does not exist" }),
    @('ownerExists', 'owner-missing', 'high', { param($Rule, $Check) $Rule.ownerKind -eq 'user' -and
            -not (& $Check.OwnerExists $Rule.owner) },
        { param($Rule) "Owner SID '$($Rule.owner)' does not exist" }),
    @('interfaceExists', 'interface-missing', 'medium', { param($Rule, $Check) $Check.InterfaceAlias.Count -gt 0 -and
            -not @($Rule.interfaceAlias -split ',' | ForEach-Object { $_.Trim() } |
                    Where-Object { $_ -eq 'Any' -or $_ -in $Check.InterfaceAlias }) },
        { param($Rule) "Interface '$($Rule.interfaceAlias)' does not exist" }),
    @('hnsNetworkExists', 'hns-network-missing', 'medium', { param($Rule, $Check) $Check.HnsNetwork.Count -gt 0 -and
            $Rule.name -match '\{(?<guid>[0-9A-Fa-f-]{36})\}' -and
            $Matches.guid -notin $Check.HnsNetwork },
        { param($Rule) "HNS network $([regex]::Match($Rule.name, '[0-9A-Fa-f-]{36}').Value) does not exist" }),
    @('deviation', 'baseline-deviation', 'low',
        { param($Rule, $Check) $Rule.deviation -and $Rule.deviation.EnabledDiffers },
        { 'Enabled differs from SystemDefaults baseline' }),
    @('serviceExists', 'service-missing', 'low', { param($Rule, $Check) $Check.Service.Count -gt 0 -and
            $Rule['service'] -and $Rule['service'] -ne 'Any' -and
            $Rule['service'] -notin $Check.Service },
        { param($Rule) "Service '$($Rule['service'])' does not exist" })
)
function Test-NRGarbageVisible {
    [CmdletBinding()] [OutputType([bool])] param([Parameter(Mandatory)] [object] $Item,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $AcceptedKey,
        [Parameter(Mandatory)] [hashtable] $Deviation, [Parameter(Mandatory)] [hashtable] $Match,
        [Parameter(Mandatory)] [hashtable] $Rule)
    $accepted = $Item.Declaration.kind -eq 'accepted' -and (Get-NRAcceptedIdentity $Item.Declaration.templateKey $Item.Declaration.signal) -in $AcceptedKey
    $realized = $Item.Signal -eq 'baseline-deviation' -and $Deviation[$Item.Name] -eq $Item.Declaration.enabled
    -not $accepted -and -not $realized -and (Test-NRPredicate -Rule $Rule -Match $Match)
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
        [AllowEmptyCollection()] [array] $AcceptedKey = @(),
        [AllowEmptyCollection()] [array] $Deviation = @()
    )
    # Snapshot inventories unless overridden; empty means unknown.
    if ($InterfaceAlias.Count -eq 0) { $InterfaceAlias = @($Snapshot['interfaces']) }
    if ($Service.Count -eq 0) { $Service = @($Snapshot['services']) }
    if ($HnsNetwork.Count -eq 0) { $HnsNetwork = @($Snapshot['hnsNetworks']) }
    $rules = @($Snapshot['rules'])
    $check = @{ ProgramExists = $ProgramExists; OwnerExists = $OwnerExists
        InterfaceAlias = $InterfaceAlias; HnsNetwork = $HnsNetwork
        Service = $Service
    }
    $items = @(
        Get-NRDuplicateGarbage -Rules $rules -Mapping @($Snapshot['appContainerMappings'])
        Get-NRPackageGarbage -Rules $rules -Package @($Snapshot.packages) `
            -Mapping @($Snapshot['appContainerMappings'])
        foreach ($rule in $rules) {
            foreach ($signal in $script:NRCheckSignal) {
                if ($signal[0] -in @($rule.garbage['checks']) -and (& $signal[3] $rule $check)) {
                    Get-NRGarbageItem -Rule $rule -Signal $signal[1] -Confidence $signal[2] -Reason (& $signal[4] $rule)
                }
            }
        }
    )
    # Filter after detection so duplicates keep full context.
    $byName = @{}; $declaredDeviation = @{}
    foreach ($rule in $rules) { $byName[$rule.name] = $rule }
    foreach ($entry in $Deviation) { $declaredDeviation[$entry['name']] = $entry['enabled'] }
    @($items | Where-Object {
            Test-NRGarbageVisible $_ $AcceptedKey $declaredDeviation $Match $byName[$_.Name]
        })
}
function Format-NRGarbageCommand {
    [CmdletBinding()] param([Parameter(Mandatory)] [array] $Same, [Parameter(Mandatory)] [string] $Command)
    if (-not $Same[0].PSObject.Properties['Signal']) { $Command; return }
    $confidence = @($Same.Confidence | Select-Object -Unique) -join '/'
    $signal = @($Same.Signal | Select-Object -Unique) -join ', '
    $reason = (@($Same.Reason | Select-Object -Unique) -join "`n") -replace 'in garbage -Commands, uncomment (exactly \d+ deletion commands?|deletion commands only for instances to remove)\.', 'uncomment $1 below.'
    $header = if ($Command -like '# Remove-NetFirewallRule*') { "# [$confidence] $signal; $([regex]::Matches($reason, '(?m)^Duplicate instance:').Count) duplicate instances$(if ($reason -match 'Choose 1 instance to keep; uncomment') { '; choose 1 to keep' })" } else { "# [$confidence] $signal; $($Same[0].Detail)" }
    $header
    '#   ' + ($reason -replace "`n", "`n#   ")
    $Command
}
function Format-NRGarbage {
    [CmdletBinding()] [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Item,
        [switch] $Commands
    )
    if ($Commands) {
        # Emit each command once, aggregating its signals/reasons.
        $lines = @(foreach ($group in $Item | Where-Object { $_.Command } | Group-Object Command) {
                Format-NRGarbageCommand -Same @($group.Group) -Command $group.Name
            })
        $lines -join "`n"
        return
    }
    if (-not $Item.Count) { 'No garbage candidates.'; return }
    $lines = foreach ($entry in $Item) {
        $declare = $entry.Declaration | ConvertTo-Json -Compress
        "[$($entry.Confidence)] $($entry.Signal) $($entry.Name) - $($entry.Detail)`n  $($entry.Reason -replace "`n", "`n  ")`n  Declare: $declare"
    }
    $lines -join "`n"
}
