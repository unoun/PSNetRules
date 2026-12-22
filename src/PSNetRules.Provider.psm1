# Enumeration provider boundary (spec sections 6, 7, 10).
#
# Enumeration needs an elevated console only for the filter cmdlets and
# Get-AppxPackage -AllUsers; rule bodies in all three stores, profiles,
# NRPT, and dynamic keywords are readable unelevated. Profiles have no
# readable SystemDefaults store, so they have no baseline for deviation
# management.
#
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'PSNetRules.Declaration.psm1') -DisableNameChecking -Force -Global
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
    $record = @{ enabled = [string]$Rule.Enabled -eq 'True'; fields = $fields }
    # Record field -> (source object, property, shape).
    $field = [ordered]@{
        name = @('rule', 'Name', 'string'); displayName = @('rule', 'DisplayName', 'string')
        group = @('rule', 'Group', 'string'); direction = @('rule', 'Direction', 'string')
        action = @('rule', 'Action', 'string'); owner = @('rule', 'Owner', 'string')
        packageFamilyName = @('rule', 'PackageFamilyName', 'string')
        program           = @('application', 'Program', 'string')
        package           = @('application', 'Package', 'string')
        protocol = @('port', 'Protocol', 'string'); service = @('service', 'Service', 'string')
        profile = @('rule', 'Profile', 'array'); localPort = @('port', 'LocalPort', 'array')
        remotePort        = @('port', 'RemotePort', 'array')
        remoteAddress     = @('address', 'RemoteAddress', 'array')
        interfaceAlias    = @('interface', 'InterfaceAlias', 'array')
    }
    foreach ($key in $field.Keys) {
        $spec = $field[$key]
        $owner = if ($spec[0] -eq 'rule') { $Rule } else { $Filter[$spec[0]] }
        $value = $owner.($spec[1])
        $record[$key] = if ($spec[2] -eq 'array') {
            ConvertTo-NRStringArray $value
        } else { [string]$value }
    }
    $record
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
    # Enumeration only: no filters. Managed nowhere, reported always.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Command)
    if (-not $Command.ContainsKey('ActiveRules')) { return }
    foreach ($rule in @(& $Command.ActiveRules)) {
        $source = [string]$rule.PolicyStoreSourceType
        if (-not $source -or $source -eq 'Local') { continue }
        $external = @{ enabled = [string]$rule.Enabled -eq 'True'; source = $source }
        foreach ($key in 'name', 'direction', 'displayName', 'group', 'action') {
            $external[$key] = [string]$rule.($key.Substring(0, 1).ToUpperInvariant() + $key.Substring(1))
        }
        $external
    }
}
# Inventory sections: name, command-table key, required, transform.
# Optional entries absent from the command table mean unknown (empty).
$script:NRInventorySection = @(
    @('profiles', 'Profiles', $true, { ConvertTo-NRDeclaredSetEntry -Kind profile -Source $_ }),
    @('nrpt', 'Nrpt', $true, { ConvertTo-NRDeclaredSetEntry -Kind nrpt -Source $_ }),
    @('dynamicKeywords', 'DynamicKeywords', $true, { ConvertTo-NRDeclaredSetEntry -Kind dynamicKeyword -Source $_ }),
    @('activeProfiles', 'ActiveProfiles', $false, { ConvertTo-NRDeclaredSetEntry -Kind profile -Source $_ }),
    @('interfaces', 'Interfaces', $false, { [string]$_ }),
    @('services', 'Services', $false, { [string]$_ }),
    @('hnsNetworks', 'HnsNetworks', $false, { [string]$_ }),
    @('appContainerMappings', 'AppContainerMappings', $false, { @{ moniker = [string]$_.Moniker; displayName = [string]$_.DisplayName } })
)
function Get-NRInventory {
    [CmdletBinding()] [OutputType([hashtable])]
    param(
        [hashtable] $Command = (Get-NRDefaultCommandTable),
        [string] $CapturedAt = [DateTimeOffset]::Now.ToString('o')
    )
    $inventory = @{
        capturedAt = $CapturedAt; osBuild = [string](& $Command.OsBuild)
        rules            = @(Get-NRStoreRule -Command $Command -PolicyStore 'PersistentStore')
        systemDefaults   = @(Get-NRStoreRule -Command $Command -PolicyStore 'SystemDefaults')
        externalRules    = @(Get-NRExternalRule -Command $Command)
        appContainerUser = "$(if ($Command.ContainsKey('CurrentUser')) { & $Command.CurrentUser })"
        packages         = @(& $Command.Packages | ForEach-Object {
                @{ name = [string]$_.Name; familyName = [string]$_.PackageFamilyName
                    fullName = [string]$_.PackageFullName
                    version  = [string]$_.Version
                } })
    }
    foreach ($section in $script:NRInventorySection) {
        $inventory[$section[0]] = @(if ($section[2] -or $Command.ContainsKey($section[1])) {
                & ($Command[$section[1]]) | ForEach-Object $section[3]
            })
    }
    $inventory
}
Export-ModuleMember -Function ConvertTo-NRRawRule, Get-NRDefaultCommandTable, Get-NRInventory
