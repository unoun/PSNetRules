# Garbage-candidate detection (spec section 10). Ignore disposition does
# not exempt a rule from this scan. Output is a reasoned report plus
# removal command strings; deleting OS rules stays manual. Filesystem
# and account existence checks are injectable boundaries so tests do not
# depend on the machine. An empty package inventory means "unknown", not
# "nothing installed", so package signals are skipped then.
Set-StrictMode -Version Latest

$script:NRVersionInPath = '\\(?<version>\d+(?:\.\d+){2,})\\'
$script:NRResourceVersion = '^@\{[^_]+_(?<version>\d+(?:\.\d+){2,})_'
$script:NRExactExcludedFields = @('Name', 'DisplayName', 'Description')

function Get-NRGarbageItem {
    [CmdletBinding()]
    param(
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
        Command    = "Remove-NetFirewallRule -Name '$($Rule.name -replace "'", "''")'"
    }
}

function Get-NRProgramVersion {
    [CmdletBinding()]
    [OutputType([version])]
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
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Rule)
    $parts = foreach ($key in $Rule.fields.Keys | Sort-Object) {
        if ($key -notin $script:NRExactExcludedFields) { "$key=$($Rule.fields[$key])" }
    }
    $parts -join "`n"
}

function Get-NRGroupByKey {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [scriptblock] $KeyOf
    )
    $Rules = @($Rules)
    $groups = @{}
    for ($index = 0; $index -lt $Rules.Count; $index++) {
        $key = & $KeyOf $Rules[$index]
        if (-not $groups.ContainsKey($key)) {
            $groups[$key] = [System.Collections.Generic.List[object]]::new()
        }
        $groups[$key].Add($Rules[$index])
    }
    $groups
}

function Get-NRExactDuplicate {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Groups)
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
    [CmdletBinding()]
    param(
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
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] $Rules)
    $exact = @(Get-NRExactDuplicate -Groups (Get-NRGroupByKey -Rules $Rules `
            -KeyOf { param($Rule) Get-NRExactKey -Rule $Rule }))
    $exactNames = @{}
    foreach ($item in $exact) { $exactNames[$item.Name] = $true }
    $exact
    Get-NRSuperseded -ExactNames $exactNames -Groups (Get-NRGroupByKey -Rules $Rules `
            -KeyOf { param($Rule) $Rule.templateKey })
}

function Get-NRPackageGarbage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Package
    )
    if ($Package.Count -eq 0) { return }
    $families = @{}
    $names = @{}
    foreach ($item in $Package) {
        $families[([string]$item.familyName).ToLowerInvariant()] = $item
        $names[([string]$item.name).ToLowerInvariant()] = $item
    }
    foreach ($rule in @($Rules)) {
        if ($rule.class -eq 'capability' -and
            -not $families.ContainsKey($rule.packageFamily.ToLowerInvariant())) {
            Get-NRGarbageItem -Rule $rule -Signal 'package-family-missing' `
                -Confidence 'high' `
                -Reason "Package family '$($rule.packageFamily)' is not installed"
        }
        if ($rule.class -eq 'guid-package') {
            $installed = $names[$rule.packageFamily.ToLowerInvariant()]
            if (-not $installed) {
                Get-NRGarbageItem -Rule $rule -Signal 'package-missing' `
                    -Confidence 'high' `
                    -Reason "Package '$($rule.packageFamily)' is not installed"
            }
            elseif ((Get-NRProgramVersion -Rule $rule) -lt [version]$installed.version) {
                Get-NRGarbageItem -Rule $rule -Signal 'package-version-old' `
                    -Confidence 'medium' `
                    -Reason "Resource reference is older than installed $($installed.version)"
            }
        }
    }
}

function Get-NRProgramGarbage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [scriptblock] $ProgramExists,
        [Parameter(Mandatory)] [scriptblock] $OwnerExists,
        [AllowEmptyCollection()] [array] $InterfaceAlias = @()
    )
    foreach ($rule in @($Rules)) {
        if ($rule.class -in 'guid-program', 'residual' -and
            $rule.program -match '^[A-Za-z]:\\' -and
            -not (& $ProgramExists $rule.program)) {
            Get-NRGarbageItem -Rule $rule -Signal 'program-missing' `
                -Confidence 'high' -Reason "Program '$($rule.program)' does not exist"
        }
        if ($rule.class -eq 'capability' -and $rule.ownerKind -eq 'user' -and
            -not (& $OwnerExists $rule.owner)) {
            Get-NRGarbageItem -Rule $rule -Signal 'owner-missing' `
                -Confidence 'high' -Reason "Owner SID '$($rule.owner)' does not exist"
        }
        if ($rule.class -eq 'hns' -and $InterfaceAlias.Count -gt 0 -and
            $rule.interfaceAlias -ne 'Any' -and $rule.interfaceAlias -notin $InterfaceAlias) {
            Get-NRGarbageItem -Rule $rule -Signal 'interface-missing' `
                -Confidence 'medium' `
                -Reason "Interface '$($rule.interfaceAlias)' does not exist"
        }
        if ($rule.class -eq 'inbox' -and $rule.deviation -and
            $rule.deviation.EnabledDiffers) {
            # Report only: inbox rules are never deletion candidates.
            [pscustomobject]@{
                Name = $rule.name; Class = $rule.class; Signal = 'inbox-deviation'
                Confidence = 'low'; Reason = 'Enabled differs from SystemDefaults baseline'
                Command = ''
            }
        }
    }
}

function Get-NRGarbage {
    [CmdletBinding()]
    param(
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
        [AllowEmptyCollection()] [array] $InterfaceAlias = @()
    )
    $rules = @($Snapshot['rules'])
    @(
        Get-NRDuplicateGarbage -Rules $rules
        Get-NRPackageGarbage -Rules $rules -Package @($Snapshot.packages)
        Get-NRProgramGarbage -Rules $rules -ProgramExists $ProgramExists `
            -OwnerExists $OwnerExists -InterfaceAlias $InterfaceAlias
    )
}

function Format-NRGarbage {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Item,
        [switch] $Commands
    )
    if ($Commands) {
        @($Item | Where-Object { $_.Command } | ForEach-Object { $_.Command }) -join "`n"
        return
    }
    if ($Item.Count -eq 0) { 'No garbage candidates.'; return }
    $lines = foreach ($entry in $Item) {
        "[$($entry.Confidence)] $($entry.Signal) $($entry.Name)`n  $($entry.Reason)"
    }
    $lines -join "`n"
}

Export-ModuleMember -Function Get-NRGarbage, Format-NRGarbage
