# Enumeration provider boundary (spec sections 6, 7, 10, 15).
#
# Real-machine facts (2026-12-19, Windows 11 build 26300): enumeration
# needs an elevated console only for the filter cmdlets and
# Get-AppxPackage -AllUsers; rule bodies in all three stores, profiles,
# NRPT, and dynamic keywords are readable unelevated. Profile
# SystemDefaults does not exist as a readable store
# (Get-NetFirewallProfile -PolicyStore SystemDefaults fails with
# "not supported"), so profiles have no baseline for deviation
# management. PolicyStoreSourceType on that machine was Local=593,
# Dynamic=3, with no GroupPolicy/MDM rules.
#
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
    # The comma keeps the result an array even for zero or one element, so
    # the inventory shape (tests/Common/PSNetRules.InventoryShape.ps1) does
    # not depend on the element count.
    if ($null -eq $Value) { , @(); return }
    , @($Value | ForEach-Object { [string]$_ })
}

function ConvertTo-NRRawRule {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [object] $Rule,
        [Parameter(Mandatory)] [hashtable] $Filter
    )
    $fields = [ordered]@{}
    foreach ($source in @($Rule) + @($Filter.Values)) {
        foreach ($property in $source.PSObject.Properties) {
            $fields[$property.Name] = (ConvertTo-NRStringArray $property.Value) -join ','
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

function Get-NRDefaultCommandTable {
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
        ActiveRules     = { Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop }
        OsBuild         = { [string](Get-CimInstance Win32_OperatingSystem).BuildNumber }
    }
}

function Get-NRExternalRule {
    # enumeration only: no filters. Managed nowhere, reported always.
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Command)
    if (-not $Command.ContainsKey('ActiveRules')) { return }
    foreach ($rule in @(& $Command.ActiveRules)) {
        $source = [string]$rule.PolicyStoreSourceType
        if ($source -and $source -ne 'Local') {
            @{
                name = [string]$rule.Name; direction = [string]$rule.Direction
                displayName = [string]$rule.DisplayName
                group = [string]$rule.Group
                action = [string]$rule.Action
                enabled = [string]$rule.Enabled -eq 'True'; source = $source
            }
        }
    }
}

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
        externalRules   = @(Get-NRExternalRule -Command $Command)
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
