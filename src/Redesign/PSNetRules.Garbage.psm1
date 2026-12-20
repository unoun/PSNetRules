# Garbage-candidate detection (spec section 10). Ignore disposition does
# not exempt a rule from this scan. Output is a reasoned report plus
Set-StrictMode -Version Latest
foreach ($moduleName in 'Template', 'Predicate') {
    Import-Module (Join-Path $PSScriptRoot "PSNetRules.$moduleName.psm1") -DisableNameChecking
}
$script:NRVersionInPath = '\\(?<version>\d+(?:\.\d+){2,})\\'
$script:NRResourceVersion = '^@\{[^_]+_(?<version>\d+(?:\.\d+){2,})_'
$script:NRExactExcludedFields = @('Name', 'DisplayName', 'Description')
function Get-NRGarbageDetail {
    # What a person needs to judge a candidate whose Name is a GUID:
    # display name, direction/action/state, protocol/port, and the
    # program or package it belongs to.
    [CmdletBinding()] [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Rule)
    $parts = [System.Collections.Generic.List[string]]::new()
    if ($Rule.displayName -and $Rule.displayName -ne $Rule.name) {
        $parts.Add([string]$Rule.displayName)
    }
    $state = if ($Rule.enabled) { 'enabled' } else { 'disabled' }
    $traffic = @($Rule.direction, $Rule.action, $state, $Rule.protocol,
        $Rule.localPort) | Where-Object { $_ }
    $parts.Add($traffic -join ' ')
    if ($Rule.program -and $Rule.program -ne 'Any') {
        $parts.Add([string]$Rule.program)
    }
    elseif ($Rule.packageFamily) {
        $parts.Add("package $($Rule.packageFamily)")
    }
    elseif ($Rule.package) {
        $parts.Add("package $($Rule.package)")
    }
    $parts -join '; '
}
function Get-NRGarbageItem {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [string] $Signal,
        [Parameter(Mandatory)] [string] $Confidence,
        [Parameter(Mandatory)] [string] $Reason
    )
    [pscustomobject]@{
        Name       = $Rule.name
        Class      = $Rule.class
        Signal     = $Signal
        Confidence = $Confidence
        Reason     = $Reason
        Detail     = Get-NRGarbageDetail -Rule $Rule
        Command    = "Remove-NetFirewallRule -Name '$($Rule.name -replace "'", "''")'"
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
    # Identity for exact duplicates: every captured field except the
    # name-bearing ones (spec section 10, WSA pairs).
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
        if ($group.Count -gt 1 -and $group[0].class -ne 'inbox') {
            for ($index = 1; $index -lt $group.Count; $index++) {
                Get-NRGarbageItem -Rule $group[$index] -Signal 'exact-duplicate' `
                    -Confidence 'high' `
                    -Reason "Identical to '$($group[0].name)' in every field except the name"
            }
        }
    }
}
function Get-NRSuperseded {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Groups,
        [Parameter(Mandatory)] [hashtable] $ExactNames
    )
    foreach ($key in $Groups.Keys) {
        $group = @($Groups[$key] | Where-Object { -not $ExactNames[$_.name] })
        if ($group.Count -gt 1 -and $group[0].class -ne 'inbox') {
            $newest = $group | Sort-Object { Get-NRProgramVersion -Rule $_ } -Descending |
                Select-Object -First 1
            foreach ($rule in $group) {
                if ($rule.name -ne $newest.name) {
                    Get-NRGarbageItem -Rule $rule -Signal 'superseded-version' `
                        -Confidence 'medium' `
                        -Reason "Template has $($group.Count) instances; newest is '$($newest.name)'"
                }
            }
        }
    }
}
function Get-NRDuplicateGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowEmptyCollection()] $Rules)
    $exact = @(Get-NRExactDuplicate -Groups (Get-NRGroupByKey -Rules $Rules `
            -KeyOf { param($Rule) Get-NRExactKey -Rule $Rule }))
    $exactNames = @{}
    foreach ($item in $exact) { $exactNames[$item.Name] = $true }
    $exact
    Get-NRSuperseded -ExactNames $exactNames -Groups (Get-NRGroupByKey -Rules $Rules `
            -KeyOf { param($Rule) $Rule.templateKey })
}
function Get-NRCapabilityGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [AllowNull()] [object] $Installed)
    if (-not $Installed) {
        Get-NRGarbageItem -Rule $Rule -Signal 'package-family-missing' `
            -Confidence 'high' `
            -Reason "Package family '$($Rule.packageFamily)' is not installed"
        return
    }
    # The Group resource reference carries the package version the rule
    # was created for; a different installed version means the rule
    # predates the current package generation.
    $groupVersion = Get-NRProgramVersion -Rule $Rule
    if ($groupVersion -ne [version]'0.0' -and
        $groupVersion -ne [version]$Installed.version) {
        Get-NRGarbageItem -Rule $Rule -Signal 'group-version-mismatch' `
            -Confidence 'medium' `
            -Reason "Group version $groupVersion differs from installed $($Installed.version)"
    }
}
function Get-NRGuidPackageGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [AllowNull()] [object] $Installed,
        [Parameter(Mandatory)] [hashtable] $Capability)
    if (-not $Installed) {
        Get-NRGarbageItem -Rule $Rule -Signal 'package-missing' `
            -Confidence 'high' `
            -Reason "Package '$($Rule.packageFamily)' is not installed"
    }
    elseif ((Get-NRProgramVersion -Rule $Rule) -lt [version]$Installed.version) {
        Get-NRGarbageItem -Rule $Rule -Signal 'package-version-old' `
            -Confidence 'medium' `
            -Reason "Resource reference is older than installed $($Installed.version)"
    }
    if ($Capability["$($Rule.packageFamily.ToLowerInvariant())|$($Rule.direction)"]) {
        # Both generations of the same package rule exist; the
        # GUID+Package form is the older generation.
        Get-NRGarbageItem -Rule $Rule -Signal 'generation-duplicate' `
            -Confidence 'medium' `
            -Reason 'Capability-form rule for the same package and direction also exists'
    }
}
function Get-NRPackageGarbage {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Package
    )
    if ($Package.Count -eq 0) { return }
    $families = @{}; $names = @{}; $capability = @{}
    foreach ($item in $Package) {
        $families[([string]$item.familyName).ToLowerInvariant()] = $item
        $names[([string]$item.name).ToLowerInvariant()] = $item
    }
    foreach ($rule in @($Rules)) {
        if ($rule.class -eq 'capability') {
            # Capability families carry the publisher suffix
            # (Contoso.App_abc); GUID+Package families do not.
            $base = $rule.packageFamily.ToLowerInvariant() -replace '_[^_]+$', ''
            $capability["$base|$($rule.direction)"] = $true
            Get-NRCapabilityGarbage -Rule $rule `
                -Installed $families[$rule.packageFamily.ToLowerInvariant()]
        }
        if ($rule.class -eq 'guid-package') {
            Get-NRGuidPackageGarbage -Rule $rule -Capability $capability `
                -Installed $names[$rule.packageFamily.ToLowerInvariant()]
        }
    }
}
function Get-NRExistenceGarbage {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [hashtable] $Check)
    $signals = [System.Collections.Generic.List[object]]::new()
    $signals.Add(@('program-missing', 'high', { $Rule.class -in 'guid-program', 'residual' -and
                $Rule.program -match '^[A-Za-z]:\\' -and
                -not (& $Check.ProgramExists $Rule.program) },
            { "Program '$($Rule.program)' does not exist" }))
    $signals.Add(@('owner-missing', 'high', { $Rule.class -eq 'capability' -and
                $Rule.ownerKind -eq 'user' -and -not (& $Check.OwnerExists $Rule.owner) },
            { "Owner SID '$($Rule.owner)' does not exist" }))
    $signals.Add(@('interface-missing', 'medium', { $Rule.class -eq 'hns' -and
                $Check.InterfaceAlias.Count -gt 0 -and -not @(
                    $Rule.interfaceAlias -split ',' | ForEach-Object { $_.Trim() } |
                        Where-Object { $_ -eq 'Any' -or $_ -in $Check.InterfaceAlias }) },
            { "Interface '$($Rule.interfaceAlias)' does not exist" }))
    $signals.Add(@('hns-network-missing', 'medium', { $Rule.class -eq 'hns' -and
                $Check.HnsNetwork.Count -gt 0 -and
                $Rule.name -match '\{(?<guid>[0-9A-Fa-f-]{36})\}' -and
                $Matches.guid -notin $Check.HnsNetwork },
            { "HNS network $([regex]::Match($Rule.name, '[0-9A-Fa-f-]{36}').Value) does not exist" }))
    foreach ($signal in $signals) {
        if (& $signal[2]) {
            Get-NRGarbageItem -Rule $Rule -Signal $signal[0] `
                -Confidence $signal[1] -Reason (& $signal[3])
        }
    }
}
function Get-NRInboxGarbage {
    # Report only: inbox rules are never deletion candidates, even
    # when the service they belong to is gone.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [AllowEmptyCollection()] [array] $Service = @())
    if ($Rule.class -ne 'inbox') { return }
    $signals = [System.Collections.Generic.List[object]]::new()
    if ($Rule.deviation -and $Rule.deviation.EnabledDiffers) {
        $signals.Add(@('inbox-deviation',
                'Enabled differs from SystemDefaults baseline'))
    }
    if ($Service.Count -gt 0 -and $Rule['service'] -and
        $Rule['service'] -ne 'Any' -and $Rule['service'] -notin $Service) {
        $signals.Add(@('service-missing',
                "Service '$($Rule['service'])' does not exist"))
    }
    foreach ($signal in $signals) {
        [pscustomobject]@{
            Name = $Rule.name; Class = $Rule.class; Signal = $signal[0]
            Confidence = 'low'; Reason = $signal[1]
            Detail = Get-NRGarbageDetail -Rule $Rule; Command = ''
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
        [AllowEmptyCollection()] [array] $HnsNetwork = @()
    )
    $check = @{ ProgramExists = $ProgramExists; OwnerExists = $OwnerExists
        InterfaceAlias = $InterfaceAlias; HnsNetwork = $HnsNetwork }
    foreach ($rule in @($Rules)) {
        Get-NRExistenceGarbage -Rule $rule -Check $check
        Get-NRInboxGarbage -Rule $rule -Service $Service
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
            }
            catch { $false }
        },
        [AllowEmptyCollection()] [array] $InterfaceAlias = @(),
        [AllowEmptyCollection()] [array] $Service = @(),
        [AllowEmptyCollection()] [array] $HnsNetwork = @(),
        [hashtable] $Match = @{}
    )
    # Existence inventories come from the snapshot capture recorded;
    # explicit parameters override them. An empty inventory means
    # unknown and disables the corresponding signal.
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
        Get-NRPackageGarbage -Rules $rules -Package @($Snapshot.packages)
        Get-NRProgramGarbage -Rules $rules -ProgramExists $ProgramExists `
            -OwnerExists $OwnerExists -InterfaceAlias $InterfaceAlias `
            -Service $Service -HnsNetwork $HnsNetwork
    )
    # Filter candidates after detection so duplicate and generation
    # signals keep the full rule set as their context. An empty
    # predicate matches every candidate rule.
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
        # One rule can be a candidate under several signals; emit its
        # removal command once, preceded by a comment aggregating every
        # signal and reason so the GUID name can be judged before pasting.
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