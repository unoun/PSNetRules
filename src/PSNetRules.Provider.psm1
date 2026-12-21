# Enumeration provider boundary (spec sections 6, 7, 10).
#
# Enumeration needs an elevated console only for the filter cmdlets and
# Get-AppxPackage -AllUsers; rule bodies in all three stores, profiles,
# NRPT, and dynamic keywords are readable unelevated. Profiles have no
# readable SystemDefaults store, so they have no baseline for deviation
# management.
#
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'PSNetRules.Declaration.psm1') -DisableNameChecking
$script:NRFilterSpecs = [ordered]@{
    address = 'Get-NetFirewallAddressFilter'; port = 'Get-NetFirewallPortFilter'
    application = 'Get-NetFirewallApplicationFilter'; service = 'Get-NetFirewallServiceFilter'
    interface = 'Get-NetFirewallInterfaceFilter'; interfaceType = 'Get-NetFirewallInterfaceTypeFilter'
    security = 'Get-NetFirewallSecurityFilter'
}
function ConvertTo-NRStringArray {
    [CmdletBinding()] [OutputType([System.Array])]
    param([AllowNull()] [object] $Value)
    # The comma keeps the result an array even for zero or one element, so
    # the inventory shape (tests/Common/PSNetRules.InventoryShape.ps1) does
    # not depend on the element count.
    if ($null -eq $Value) { , @(); return }
    , @($Value | ForEach-Object { [string]$_ })
}
function ConvertTo-NRRawRule {
    [CmdletBinding()] [OutputType([hashtable])]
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
        name              = [string]$Rule.Name
        displayName       = [string]$Rule.DisplayName
        group             = [string]$Rule.Group
        enabled           = [string]$Rule.Enabled -eq 'True'
        direction         = [string]$Rule.Direction
        action            = [string]$Rule.Action
        profile           = ConvertTo-NRStringArray $Rule.Profile
        owner             = [string]$Rule.Owner
        packageFamilyName = [string]$Rule.PackageFamilyName
        program           = [string]$Filter.application.Program
        package           = [string]$Filter.application.Package
        protocol          = [string]$Filter.port.Protocol
        localPort         = ConvertTo-NRStringArray $Filter.port.LocalPort
        remotePort        = ConvertTo-NRStringArray $Filter.port.RemotePort
        remoteAddress     = ConvertTo-NRStringArray $Filter.address.RemoteAddress
        interfaceAlias    = ConvertTo-NRStringArray $Filter.interface.InterfaceAlias
        service           = [string]$Filter.service.Service
        fields            = $fields
    }
}
function Get-NRStoreRule {
    # Completeness: enumeration during an OS-side change can return a
    # rule without its filters, or filters without their rule. Either
    # way the capture would silently mix two states, so it fails here
    # instead of writing a snapshot; the next capture self-heals.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Command,
        [Parameter(Mandatory)] [string] $PolicyStore
    )
    $rules = @(& $Command.Rules $PolicyStore)
    $names = @($rules | ForEach-Object { [string]$_.Name })
    if (@($names | Select-Object -Unique).Count -ne $names.Count) {
        throw "Capture incomplete: duplicate rule names in $PolicyStore."
    }
    $filters = @{}
    foreach ($kind in $script:NRFilterSpecs.Keys) {
        $index = @{}
        foreach ($item in @(& $Command.Filters $kind $PolicyStore)) {
            $index[[string]$item.InstanceID] = $item
        }
        if ($index.Count -ne $rules.Count) {
            throw "Capture incomplete: $kind filter count differs from rule count in $PolicyStore."
        }
        $filters[$kind] = $index
    }
    foreach ($rule in $rules) {
        $filter = @{}
        foreach ($kind in $script:NRFilterSpecs.Keys) {
            $filter[$kind] = $filters[$kind][[string]$rule.Name]
            if (-not $filter[$kind]) {
                throw "Capture incomplete: missing $kind filter for rule '$($rule.Name)' in $PolicyStore."
            }
        }
        ConvertTo-NRRawRule -Rule $rule -Filter $filter
    }
}
function Get-NRDefaultCommandTable {
    [CmdletBinding()] [OutputType([hashtable])]
    param()
    @{
        Rules                = { param($Store) Get-NetFirewallRule -PolicyStore $Store -All -ErrorAction Stop }
        Filters              = {
            param($Kind, $Store)
            & $script:NRFilterSpecs[$Kind] -All -PolicyStore $Store -ErrorAction Stop
        }
        Profiles             = { Get-NetFirewallProfile -PolicyStore PersistentStore -ErrorAction Stop }
        ActiveProfiles       = { Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop }
        Nrpt                 = { Get-DnsClientNrptRule -ErrorAction Stop }
        DynamicKeywords      = { Get-NetFirewallDynamicKeywordAddress -All -PolicyStore PersistentStore -ErrorAction Stop }
        Packages             = { Get-AppxPackage -AllUsers -ErrorAction Stop }
        ActiveRules          = { Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop }
        OsBuild              = { [string](Get-CimInstance Win32_OperatingSystem).BuildNumber }
        Interfaces           = { Get-NetAdapter -ErrorAction Stop | ForEach-Object { $_.Name } }
        Services             = { Get-Service -ErrorAction Stop | ForEach-Object { $_.Name } }
        HnsNetworks          = {
            if (Get-Command Get-HnsNetwork -ErrorAction Ignore) {
                Get-HnsNetwork -ErrorAction Stop | ForEach-Object { [string]$_.Id }
            }
        }
        AppContainerMappings = { Get-ChildItem 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings' -ErrorAction Ignore |
                ForEach-Object { Get-ItemProperty $_.PSPath -ErrorAction Ignore } } # HKCU: capture user only
        CurrentUser          = { [System.Security.Principal.WindowsIdentity]::GetCurrent().Name }
    }
}
function Get-NRExternalRule {
    # enumeration only: no filters. Managed nowhere, reported always.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Command)
    if (-not $Command.ContainsKey('ActiveRules')) { return }
    foreach ($rule in @(& $Command.ActiveRules)) {
        $source = [string]$rule.PolicyStoreSourceType
        if ($source -and $source -ne 'Local') {
            @{
                name = [string]$rule.Name; direction = [string]$rule.Direction
                displayName = [string]$rule.DisplayName
                group       = [string]$rule.Group
                action      = [string]$rule.Action
                enabled = [string]$rule.Enabled -eq 'True'; source = $source
            }
        }
    }
}
function Get-NRInventoryName {
    # Optional name inventories (interfaces, services, HNS networks)
    # that garbage signals check existence against. A command table
    # without the key means unknown, represented as an empty list.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Command,
        [Parameter(Mandatory)] [string] $Key)
    if ($Command.ContainsKey($Key)) {
        & $Command.$Key | ForEach-Object { [string]$_ }
    }
}
function Get-NRInventory {
    [CmdletBinding()] [OutputType([hashtable])]
    param(
        [hashtable] $Command = (Get-NRDefaultCommandTable),
        [string] $CapturedAt = [DateTimeOffset]::Now.ToString('o')
    )
    @{
        capturedAt           = $CapturedAt
        osBuild              = [string](& $Command.OsBuild)
        rules                = @(Get-NRStoreRule -Command $Command -PolicyStore 'PersistentStore')
        systemDefaults       = @(Get-NRStoreRule -Command $Command -PolicyStore 'SystemDefaults')
        profiles             = @(& $Command.Profiles | ForEach-Object {
                ConvertTo-NRDeclaredSetEntry -Kind profile -Source $_ })
        activeProfiles       = @(if ($Command.ContainsKey('ActiveProfiles')) {
                & $Command.ActiveProfiles | ForEach-Object {
                    ConvertTo-NRDeclaredSetEntry -Kind profile -Source $_ }
            })
        nrpt                 = @(& $Command.Nrpt | ForEach-Object {
                ConvertTo-NRDeclaredSetEntry -Kind nrpt -Source $_ })
        dynamicKeywords      = @(& $Command.DynamicKeywords | ForEach-Object {
                ConvertTo-NRDeclaredSetEntry -Kind dynamicKeyword -Source $_ })
        externalRules        = @(Get-NRExternalRule -Command $Command)
        interfaces           = @(Get-NRInventoryName -Command $Command -Key Interfaces)
        services        = @(Get-NRInventoryName -Command $Command -Key Services); hnsNetworks = @(Get-NRInventoryName -Command $Command -Key HnsNetworks)
        appContainerMappings = @(if ($Command.ContainsKey('AppContainerMappings')) {
                & $Command.AppContainerMappings | ForEach-Object { @{ moniker = [string]$_.Moniker; displayName = [string]$_.DisplayName } }
            })
        appContainerUser     = "$(if ($Command.ContainsKey('CurrentUser')) { & $Command.CurrentUser })"
        packages             = @(& $Command.Packages | ForEach-Object {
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
