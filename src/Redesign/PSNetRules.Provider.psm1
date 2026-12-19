# Enumeration provider boundary (spec sections 6, 7, 10, 15).
#
# Everything that talks to Windows lives behind a command table so tests
# can substitute fakes and the rest of the system only sees plain inventory
# records. The default table calls the real cmdlets; those calls are
# UNVERIFIED on a real machine in this redesign (the legacy module used the
# same cmdlets, but argument details and which enumerations need elevation
# are open items in spec section 15). Capture is expected to run in an
# admin console; this module does not elevate and does not change OS state.
Set-StrictMode -Version Latest

$script:NRFilterSpecs = [ordered]@{
    address     = 'Get-NetFirewallAddressFilter'
    port        = 'Get-NetFirewallPortFilter'
    application = 'Get-NetFirewallApplicationFilter'
    service     = 'Get-NetFirewallServiceFilter'
    interface   = 'Get-NetFirewallInterfaceFilter'
}

function ConvertTo-NRStringArray {
    [CmdletBinding()]
    [OutputType([System.Array])]
    param([AllowNull()] [object] $Value)
    if ($null -eq $Value) { @(); return }
    @($Value | ForEach-Object { [string]$_ })
}

<#
.SYNOPSIS
    Converts one enumerated rule plus its filters to a raw record.
#>
function ConvertTo-NRRawRule {
    # Boundary conversion: CIM-ish objects in, invariant hashtable out.
    # Enabled arrives as bool or as the strings 'True'/'False' depending on
    # the source; both are settled here.
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [object] $Rule,
        [Parameter(Mandatory)] [hashtable] $Filter
    )
    $fields = [ordered]@{}
    foreach ($source in @($Rule) + @($Filter.Values)) {
        foreach ($property in $source.PSObject.Properties) {
            $fields[$property.Name] = (@(ConvertTo-NRStringArray $property.Value) -join ',')
        }
    }
    @{
        name           = [string]$Rule.Name
        displayName    = [string]$Rule.DisplayName
        group          = [string]$Rule.Group
        enabled        = [string]$Rule.Enabled -eq 'True'
        direction      = [string]$Rule.Direction
        action         = [string]$Rule.Action
        profile        = ConvertTo-NRStringArray $Rule.Profile
        owner          = [string]$Rule.Owner
        program        = [string]$Filter.application.Program
        package        = [string]$Filter.application.Package
        protocol       = [string]$Filter.port.Protocol
        localPort      = ConvertTo-NRStringArray $Filter.port.LocalPort
        remotePort     = ConvertTo-NRStringArray $Filter.port.RemotePort
        remoteAddress  = ConvertTo-NRStringArray $Filter.address.RemoteAddress
        interfaceAlias = ConvertTo-NRStringArray $Filter.interface.InterfaceAlias
        service        = [string]$Filter.service.Service
        fields         = $fields
    }
}

function Get-NRStoreRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Command,
        [Parameter(Mandatory)] [string] $PolicyStore
    )
    $rules = @(& $Command.Rules $PolicyStore)
    $filters = @{}
    foreach ($kind in $script:NRFilterSpecs.Keys) {
        $index = @{}
        foreach ($item in @(& $Command.Filters $kind $PolicyStore)) {
            $index[[string]$item.InstanceID] = $item
        }
        $filters[$kind] = $index
    }
    foreach ($rule in $rules) {
        $filter = @{}
        foreach ($kind in $script:NRFilterSpecs.Keys) {
            $filter[$kind] = $filters[$kind][[string]$rule.Name]
        }
        ConvertTo-NRRawRule -Rule $rule -Filter $filter
    }
}

<#
.SYNOPSIS
    Returns the default (real Windows) enumeration command table.
#>
function Get-NRDefaultCommandTable {
    # UNVERIFIED on a real machine for the redesign; see module header.
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    @{
        Rules           = { param($Store) Get-NetFirewallRule -PolicyStore $Store -All -ErrorAction Stop }
        Filters         = {
            param($Kind, $Store)
            & $script:NRFilterSpecs[$Kind] -All -PolicyStore $Store -ErrorAction Stop
        }
        Profiles        = { Get-NetFirewallProfile -PolicyStore PersistentStore -ErrorAction Stop }
        Nrpt            = { Get-DnsClientNrptRule -ErrorAction Stop }
        DynamicKeywords = { Get-NetFirewallDynamicKeywordAddress -All -PolicyStore PersistentStore -ErrorAction Stop }
        Packages        = { Get-AppxPackage -AllUsers -ErrorAction Stop }
        OsBuild         = { [string](Get-CimInstance Win32_OperatingSystem).BuildNumber }
    }
}

<#
.SYNOPSIS
    Enumerates the full inventory through a command table.
#>
function Get-NRInventory {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [hashtable] $Command = (Get-NRDefaultCommandTable),
        [string] $CapturedAt = [DateTimeOffset]::Now.ToString('o')
    )
    @{
        capturedAt      = $CapturedAt
        osBuild         = [string](& $Command.OsBuild)
        rules           = @(Get-NRStoreRule -Command $Command -PolicyStore 'PersistentStore')
        systemDefaults  = @(Get-NRStoreRule -Command $Command -PolicyStore 'SystemDefaults')
        profiles        = @(& $Command.Profiles | ForEach-Object {
                @{
                    name                   = [string]$_.Name
                    enabled                = [string]$_.Enabled -eq 'True'
                    defaultInboundAction   = [string]$_.DefaultInboundAction
                    defaultOutboundAction  = [string]$_.DefaultOutboundAction
                }
            })
        nrpt            = @(& $Command.Nrpt | ForEach-Object {
                @{
                    id          = [string]$_.Name
                    namespace   = ConvertTo-NRStringArray $_.Namespace
                    nameServers = ConvertTo-NRStringArray $_.NameServers
                    displayName = [string]$_.DisplayName
                }
            })
        dynamicKeywords = @(& $Command.DynamicKeywords | ForEach-Object {
                @{
                    id        = [string]$_.Id
                    keyword   = [string]$_.Keyword
                    addresses = ConvertTo-NRStringArray $_.Addresses
                }
            })
        packages        = @(& $Command.Packages | ForEach-Object {
                @{
                    name       = [string]$_.Name
                    familyName = [string]$_.PackageFamilyName
                    fullName   = [string]$_.PackageFullName
                    version    = [string]$_.Version
                }
            })
    }
}

Export-ModuleMember -Function ConvertTo-NRRawRule, Get-NRDefaultCommandTable, Get-NRInventory
