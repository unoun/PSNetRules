BeforeAll {
    Import-Module "$PSScriptRoot/../../src/Redesign/PSNetRules.Provider.psm1" -Force
    . "$PSScriptRoot/../Common/PSNetRules.InventoryShape.ps1"

    function New-FakeRule {
        param([string] $Name = 'Rule-A', [object] $Enabled = 'True')
        [pscustomobject]@{
            Name = $Name; DisplayName = "Display $Name"; Group = 'Group-A'
            Enabled = $Enabled; Direction = 'Inbound'; Action = 'Allow'
            Profile = @('Private', 'Public'); Owner = 'S-1-5-18'
        }
    }
    function New-FakeFilterSet {
        param([string] $Name = 'Rule-A')
        @{
            address     = [pscustomobject]@{ InstanceID = $Name; RemoteAddress = @('Any') }
            port        = [pscustomobject]@{ InstanceID = $Name; Protocol = 'TCP'; LocalPort = @('443'); RemotePort = @('Any') }
            application = [pscustomobject]@{ InstanceID = $Name; Program = 'C:\App\app.exe'; Package = $null }
            service     = [pscustomobject]@{ InstanceID = $Name; Service = 'Any' }
            interface   = [pscustomobject]@{ InstanceID = $Name; InterfaceAlias = @('Any') }
        }
    }
}

Describe 'ConvertTo-NRRawRule' {
    It 'converts rule and filters to a raw record' {
        $raw = ConvertTo-NRRawRule -Rule (New-FakeRule) -Filter (New-FakeFilterSet)
        $raw.name | Should-Be 'Rule-A'
        $raw.enabled | Should-BeTrue
        $raw.program | Should-Be 'C:\App\app.exe'
        $raw.localPort | Should-BeCollection @('443')
        $raw.profile | Should-BeCollection @('Private', 'Public')
        $raw.fields['Protocol'] | Should-Be 'TCP'
        $raw.fields['Profile'] | Should-Be 'Private,Public'
    }
    It 'settles boolean and string Enabled forms' {
        (ConvertTo-NRRawRule -Rule (New-FakeRule -Enabled $true) -Filter (New-FakeFilterSet)).enabled |
            Should-BeTrue
        (ConvertTo-NRRawRule -Rule (New-FakeRule -Enabled 'False') -Filter (New-FakeFilterSet)).enabled |
            Should-BeFalse
    }
    It 'turns null collections into empty arrays' {
        $rule = New-FakeRule
        $rule.Profile = $null
        (ConvertTo-NRRawRule -Rule $rule -Filter (New-FakeFilterSet)).profile.Count | Should-Be 0
    }
}

Describe 'Get-NRInventory' {
    It 'enumerates through an injected command table' {
        $command = @{
            Rules           = { param($Store) @(New-FakeRule -Name "Rule-$Store") }
            Filters         = {
                param($Kind, $Store)
                @((New-FakeFilterSet -Name "Rule-$Store")[$Kind])
            }
            Profiles        = {
                @([pscustomobject]@{
                        Name = 'Private'; Enabled = 'True'
                        DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'
                    })
            }
            Nrpt            = {
                @([pscustomobject]@{
                        Name = '{NRPT}'; Namespace = @('.example')
                        NameServers = @('0.0.0.0'); DisplayName = 'Block example'
                    })
            }
            DynamicKeywords = {
                @([pscustomobject]@{ Id = '{DK}'; Keyword = 'kw'; Addresses = @('192.0.2.1') })
            }
            Packages        = {
                @([pscustomobject]@{
                        Name = 'Contoso.App'; PackageFamilyName = 'Contoso.App_abc'
                        PackageFullName = 'Contoso.App_1.0.0.0_x64__abc'; Version = '1.0.0.0'
                    })
            }
            OsBuild         = { '26100' }
        }
        $inventory = Get-NRInventory -Command $command -CapturedAt '2026-12-19T00:00:00+09:00'
        $inventory.osBuild | Should-Be '26100'
        $inventory.rules[0].name | Should-Be 'Rule-PersistentStore'
        $inventory.systemDefaults[0].name | Should-Be 'Rule-SystemDefaults'
        $inventory.profiles[0].enabled | Should-BeTrue
        $inventory.nrpt[0].namespace | Should-BeCollection @('.example')
        $inventory.dynamicKeywords[0].keyword | Should-Be 'kw'
        $inventory.packages[0].familyName | Should-Be 'Contoso.App_abc'
    }
    It 'exposes a default command table with every enumeration' {
        $table = Get-NRDefaultCommandTable
        foreach ($key in 'Rules', 'Filters', 'Profiles', 'ActiveProfiles', 'Nrpt', 'DynamicKeywords', 'Packages', 'OsBuild') {
            $table[$key] | Should-HaveType [scriptblock]
        }
    }
}

Describe 'external rule enumeration' {
    It 'keeps only non-Local origins from ActiveStore' {
        $command = @{
            Rules = { param($Store) @() }
            Filters = { param($Kind, $Store) @() }
            Profiles = { @() }; Nrpt = { @() }; DynamicKeywords = { @() }
            Packages = { @() }; OsBuild = { '26100' }
            ActiveRules = {
                @(
                    [pscustomobject]@{ Name = 'Local-Rule'; Direction = 'Inbound'
                        Action = 'Allow'; Enabled = 'True'
                        PolicyStoreSourceType = 'Local' }
                    [pscustomobject]@{ Name = 'Gpo-Rule'; Direction = 'Inbound'
                        DisplayName = 'GPO Rule'; Group = 'GpoGroup'
                        Action = 'Allow'; Enabled = 'True'
                        PolicyStoreSourceType = 'GroupPolicy' }
                    [pscustomobject]@{ Name = 'Mdm-Rule'; Direction = 'Outbound'
                        DisplayName = 'MDM Rule'; Group = ''
                        Action = 'Block'; Enabled = 'False'
                        PolicyStoreSourceType = 'MDM' }
                )
            }
        }
        $inventory = Get-NRInventory -Command $command
        @($inventory.externalRules.name) |
            Should-BeCollection @('Gpo-Rule', 'Mdm-Rule')
        $inventory.externalRules[0].source | Should-Be 'GroupPolicy'
        $inventory.externalRules[0].displayName | Should-Be 'GPO Rule'
        $inventory.externalRules[0].group | Should-Be 'GpoGroup'
        $inventory.externalRules[1].enabled | Should-BeFalse
    }
    It 'tolerates a command table without ActiveRules' {
        $command = @{
            Rules = { param($Store) @() }
            Filters = { param($Kind, $Store) @() }
            Profiles = { @() }; Nrpt = { @() }; DynamicKeywords = { @() }
            Packages = { @() }; OsBuild = { '26100' }
        }
        @(Get-NRInventory -Command $command).externalRules.Count | Should-Be 0
    }
}

Describe 'Get-NRDefaultCommandTable invocation' {
    It 'calls the real cmdlets with the expected arguments' {
        $global:NRStubCalls = [System.Collections.Generic.List[string]]::new()
        $stubNames = 'Get-NetFirewallRule', 'Get-NetFirewallAddressFilter',
            'Get-NetFirewallPortFilter', 'Get-NetFirewallApplicationFilter',
            'Get-NetFirewallServiceFilter', 'Get-NetFirewallInterfaceFilter',
            'Get-NetFirewallProfile', 'Get-DnsClientNrptRule',
            'Get-NetFirewallDynamicKeywordAddress', 'Get-AppxPackage',
            'Get-CimInstance'
        try {
            foreach ($stubName in $stubNames) {
                $body = {
                    [CmdletBinding()]
                    param([string] $PolicyStore, [switch] $All, [switch] $AllUsers,
                        [Parameter(Position = 0)] [string] $ClassName)
                    $global:NRStubCalls.Add(
                        "$($MyInvocation.MyCommand.Name) store=$PolicyStore all=$All allUsers=$AllUsers class=$ClassName")
                    if ($MyInvocation.MyCommand.Name -eq 'Get-CimInstance') {
                        [pscustomobject]@{ BuildNumber = '26100' }
                    }
                }
                Set-Item -Path "Function:\global:$stubName" -Value $body
            }
            $table = Get-NRDefaultCommandTable
            $null = & $table.Rules 'PersistentStore'
            $null = & $table.Filters 'port' 'SystemDefaults'
            $null = & $table.Profiles
            $null = & $table.ActiveProfiles
            $null = & $table.Nrpt
            $null = & $table.DynamicKeywords
            $null = & $table.Packages
            $null = & $table.ActiveRules
            & $table.OsBuild | Should-Be '26100'
            @($global:NRStubCalls) | Should-BeCollection @(
                'Get-NetFirewallRule store=PersistentStore all=True allUsers=False class='
                'Get-NetFirewallPortFilter store=SystemDefaults all=True allUsers=False class='
                'Get-NetFirewallProfile store=PersistentStore all=False allUsers=False class='
                'Get-NetFirewallProfile store=ActiveStore all=False allUsers=False class='
                'Get-DnsClientNrptRule store= all=False allUsers=False class='
                'Get-NetFirewallDynamicKeywordAddress store=PersistentStore all=True allUsers=False class='
                'Get-AppxPackage store= all=False allUsers=True class='
                'Get-NetFirewallRule store=ActiveStore all=False allUsers=False class='
                'Get-CimInstance store= all=False allUsers=False class=Win32_OperatingSystem')
        }
        finally {
            foreach ($stubName in $stubNames) {
                Remove-Item -Path "Function:\global:$stubName" `
                    -ErrorAction SilentlyContinue
            }
            Remove-Variable -Name NRStubCalls -Scope Global `
                -ErrorAction SilentlyContinue
        }
    }
}

Describe 'inventory shape contract' {
    # The same Test-NRInventoryShape runs against the real provider in
    # contract-tests/PSNetRules.Redesign.Contract.Tests.ps1. Here it pins
    # the mock side: fake cmdlets must produce exactly the shape the
    # implementation consumes, or the unit tests prove nothing.
    BeforeAll {
        $script:ShapeCommand = @{
            Rules           = { param($Store) @(New-FakeRule -Name "Rule-$Store") }
            Filters         = {
                param($Kind, $Store)
                @((New-FakeFilterSet -Name "Rule-$Store")[$Kind])
            }
            Profiles        = {
                @([pscustomobject]@{
                        Name = 'Private'; Enabled = 'True'
                        DefaultInboundAction = 'Block'
                        DefaultOutboundAction = 'Allow'
                    })
            }
            ActiveProfiles  = {
                @([pscustomobject]@{
                        Name = 'Private'; Enabled = 'True'
                        DefaultInboundAction = 'Allow'
                        DefaultOutboundAction = 'Allow'
                    })
            }
            Nrpt            = {
                @([pscustomobject]@{
                        Name = '{NRPT}'; Namespace = @('.example')
                        NameServers = @('0.0.0.0'); DisplayName = 'Block'
                    })
            }
            DynamicKeywords = {
                @([pscustomobject]@{
                        Id = '{DK}'; Keyword = 'kw'; Addresses = @('192.0.2.1')
                    })
            }
            Packages        = {
                @([pscustomobject]@{
                        Name = 'Contoso.App'
                        PackageFamilyName = 'Contoso.App_abc'
                        PackageFullName = 'Contoso.App_1.0.0.0_x64__abc'
                        Version = '1.0.0.0'
                    })
            }
            ActiveRules     = {
                @([pscustomobject]@{
                        Name = 'Gpo-Rule'; Direction = 'Inbound'
                        DisplayName = 'GPO Rule'; Group = 'GpoGroup'
                        Action = 'Allow'; Enabled = 'True'
                        PolicyStoreSourceType = 'GroupPolicy'
                    })
            }
            OsBuild         = { '26100' }
        }
    }
    It 'holds for an inventory built from fake cmdlets' {
        $inventory = Get-NRInventory -Command $script:ShapeCommand
        $violation = Test-NRInventoryShape -Inventory $inventory
        $violation.Count | Should-Be 0
    }
    It 'keeps single-element and empty collections as arrays' {
        $inventory = Get-NRInventory -Command $script:ShapeCommand
        $inventory.rules[0].localPort -is [array] | Should-BeTrue
        $inventory.rules[0].localPort.Count | Should-Be 1
        $inventory.nrpt[0].namespace -is [array] | Should-BeTrue
        $inventory.activeProfiles[0].name | Should-Be 'Private'
        $inventory.activeProfiles[0].defaultInboundAction | Should-Be 'Allow'
    }
    It 'reports drift instead of throwing' {
        $inventory = Get-NRInventory -Command $script:ShapeCommand
        $inventory.rules[0].localPort = '443'
        $inventory.Remove('packages')
        $inventory.rules += $inventory.rules[0]
        $violation = Test-NRInventoryShape -Inventory $inventory
        $violation -join "`n" | Should-MatchString 'localPort is not a string array'
        $violation -join "`n" | Should-MatchString "missing key 'packages'"
        $violation -join "`n" | Should-MatchString 'duplicate name'
    }
}
