Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    #requires -Version 7
    # Contract tests: read-only checks that the real Windows cmdlets
    # still match what the Provider and its mocks assume (spec
    # section 15). Run elevated on Windows via Run-ContractTests.ps1;
    # nothing on the system is created, updated, or deleted.
    #
    # The centre of this suite is the inventory shape contract
    # (tests/Common/PSNetRules.InventoryShape.ps1): unit tests apply it to
    # inventories built from fake cmdlets, this suite applies the identical
    # check to the inventory enumerated from the real cmdlets. If either side
    # drifts, one of the two suites fails.
    #

    BeforeAll {
        . "$PSScriptRoot/../tests/Common/Reload-PSNetRulesParts.ps1"
        if ($env:OS -ne 'Windows_NT') {
            throw 'Contract tests require Windows. No system changes are made.'
        }
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole(
                [System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Contract tests require an elevated (administrator) console, matching the capture premise.'
        }
        Import-Module NetSecurity -ErrorAction Stop
        Import-Module DnsClient -ErrorAction Stop
        $repositoryRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repositoryRoot 'tests/Common/PSNetRules.InventoryShape.ps1')

        # Enumerated once: every test below reads the same real inventory.
        $script:Inventory = Get-NRInventory
        $script:FilterCmdlet = 'Get-NetFirewallAddressFilter',
        'Get-NetFirewallPortFilter', 'Get-NetFirewallApplicationFilter',
        'Get-NetFirewallServiceFilter', 'Get-NetFirewallInterfaceFilter',
        'Get-NetFirewallInterfaceTypeFilter', 'Get-NetFirewallSecurityFilter'
    }

    Describe 'default command table cmdlet contract' {
        It 'names only cmdlets and parameters that exist on this machine' {
            # Derived mechanically from the default command table's scriptblocks,
            # so adding an enumeration to the Provider extends this check
            # without editing the test. The Filters entry invokes a cmdlet name
            # held in a variable; those seven are checked by the next test.
            $table = Get-NRDefaultCommandTable
            $checked = 0
            foreach ($key in $table.Keys) {
                $commandAst = $table[$key].Ast.FindAll({
                        param($node)
                        $node -is [System.Management.Automation.Language.CommandAst]
                    }, $true)
                foreach ($ast in $commandAst) {
                    $name = $ast.GetCommandName()
                    if (-not $name) { continue }
                    $command = Get-Command $name -ErrorAction Stop
                    foreach ($element in $ast.CommandElements) {
                        if ($element -is
                            [System.Management.Automation.Language.CommandParameterAst]) {
                            $command.Parameters.ContainsKey($element.ParameterName) |
                                Should-BeTrue -Because `
                                    "$name must expose -$($element.ParameterName) (command table entry '$key')"
                        }
                    }
                    $checked++
                }
            }
            $checked | Should-BeGreaterThan 0
        }
        It 'exposes -All and -PolicyStore on every filter cmdlet' {
            foreach ($name in $script:FilterCmdlet) {
                $command = Get-Command $name -ErrorAction Stop
                $command.Parameters.ContainsKey('All') | Should-BeTrue `
                    -Because "$name is called with -All"
                $command.Parameters.ContainsKey('PolicyStore') | Should-BeTrue `
                    -Because "$name is called with -PolicyStore"
            }
        }
    }

    Describe 'real inventory shape contract' {
        It 'satisfies the same shape the mocks promise' {
            $violation = Test-NRInventoryShape -Inventory $script:Inventory
            $violation.Count | Should-Be 0 -Because ($violation -join '; ')
        }
        It 'takes capability package families from PackageFamilyName' {
            # ConvertTo-NRRuleRecord deliberately leaves class unset; the
            # snapshot applies the default policy, whose capability class
            # requires both the capability name form and PackageFamilyName.
            $snapshot = Get-NRSnapshot -Inventory $script:Inventory `
                -Policy (Get-NRDefaultPolicy) -FullCheck $false
            $record = @($snapshot.rules)
            $violation = Test-NRPackageFamilyShape -Record $record
            $violation.Count | Should-Be 0 -Because ($violation -join '; ')
            $capability = @($record | Where-Object { $_.class -eq 'capability' })
            $capability.Count | Should-BeGreaterThan 0
            @($capability | Where-Object { -not $_.packageFamilyName }).Count |
                Should-Be 0
        }
        It 'enumerates rules, defaults, profiles, and packages' {
            $script:Inventory.rules.Count | Should-BeGreaterThan 0
            $script:Inventory.systemDefaults.Count | Should-BeGreaterThan 0
            $script:Inventory.profiles.Count | Should-Be 3
            $script:Inventory.activeProfiles.Count | Should-Be 3
            $script:Inventory.packages.Count | Should-BeGreaterThan 0
            $script:Inventory.osBuild | Should-MatchString '^\d+$'
        }
        It 'joins every filter to a rule by InstanceID without gaps or duplicates' {
            # The Provider indexes filters by InstanceID and looks them up by
            # rule Name; this pins both halves of that assumption per store.
            foreach ($store in 'PersistentStore', 'SystemDefaults') {
                $rule = @(Get-NetFirewallRule -PolicyStore $store -All `
                        -ErrorAction Stop)
                $ruleName = @{}
                foreach ($item in $rule) {
                    [string]$item.InstanceID | Should-Be ([string]$item.Name) `
                        -Because 'the Provider joins filters by rule Name'
                    $ruleName[[string]$item.Name] = $true
                }
                foreach ($cmdlet in $script:FilterCmdlet) {
                    $filter = @(& $cmdlet -All -PolicyStore $store `
                            -ErrorAction Stop)
                    $seen = @{}
                    foreach ($item in $filter) {
                        $id = [string]$item.InstanceID
                        [bool]$id | Should-BeTrue `
                            -Because "$cmdlet ($store) must expose InstanceID"
                        $seen.ContainsKey($id) | Should-BeFalse `
                            -Because "$cmdlet ($store) returned duplicate InstanceID '$id'"
                        $seen[$id] = $true
                        $ruleName.ContainsKey($id) | Should-BeTrue `
                            -Because "$cmdlet ($store) filter '$id' has no rule"
                    }
                    $seen.Count | Should-Be $ruleName.Count `
                        -Because "every $store rule needs exactly one $cmdlet filter"
                }
            }
        }
        It 'never reports store metadata as an inbox field deviation' {
            # PolicyStoreSource/Type describe the store a rule was enumerated
            # from, so they always differ between the PersistentStore copy and
            # the SystemDefaults baseline. Genuine field deviations may exist
            # on a machine; store metadata must never be among them.
            $baseline = @{}
            foreach ($raw in @($script:Inventory.systemDefaults)) {
                $baseline[$raw.name] = ConvertTo-NRRuleRecord -Raw $raw `
                    -InSystemDefaults $true
            }
            $storeMetadata = 'Name', 'InstanceID', 'PolicyStore',
            'PolicyStoreSource', 'PolicyStoreSourceType', 'PrimaryStatus',
            'Status', 'EnforcementStatus', 'PSComputerName', 'CimClass',
            'CimInstanceProperties', 'CimSystemProperties'
            $checked = 0
            foreach ($raw in @($script:Inventory.rules)) {
                if (-not $baseline.ContainsKey($raw.name)) { continue }
                $record = ConvertTo-NRRuleRecord -Raw $raw -InSystemDefaults $true
                $deviation = Get-NRDeviation -Rule $record `
                    -Baseline $baseline[$raw.name] -Full $true
                foreach ($field in @($deviation.ChangedFields)) {
                    $field -in $storeMetadata | Should-BeFalse `
                        -Because "'$($raw.name)' deviation lists store metadata '$field'"
                }
                $checked++
            }
            $checked | Should-BeGreaterThan 0
        }
        It 'stringifies Enabled as True or False on real rules' {
            foreach ($store in 'PersistentStore', 'SystemDefaults') {
                $value = @(Get-NetFirewallRule -PolicyStore $store -All `
                        -ErrorAction Stop |
                        ForEach-Object { [string]$_.Enabled } | Sort-Object -Unique)
                foreach ($item in $value) {
                    $item -in 'True', 'False' | Should-BeTrue `
                        -Because "Enabled stringified as '$item'"
                }
            }
        }
    }

    Describe 'recorded real-machine facts' {
        # Machine-dependent values with no fixed expected result. These pass
        # either way; the output is the result.
        It 'records PolicyStoreSourceType values in ActiveStore' {
            $source = @(Get-NetFirewallRule -PolicyStore ActiveStore `
                    -ErrorAction Stop |
                    Group-Object { [string]$_.PolicyStoreSourceType } |
                    ForEach-Object { "$($_.Name)=$($_.Count)" })
            Write-Information "PolicyStoreSourceType: $($source -join ', ')" `
                -InformationAction Continue
            $source.Count | Should-BeGreaterThan 0
        }
        It 'records whether profile SystemDefaults are readable' {
            try {
                $profileEntry = @(Get-NetFirewallProfile -PolicyStore SystemDefaults `
                        -ErrorAction Stop)
                $summary = $profileEntry | ForEach-Object {
                    "$($_.Name): enabled=$($_.Enabled) in=$($_.DefaultInboundAction) out=$($_.DefaultOutboundAction)"
                }
                Write-Information "Profile SystemDefaults readable: $($summary -join '; ')" `
                    -InformationAction Continue
            } catch {
                Write-Information "Profile SystemDefaults not readable: $($_.Exception.Message)" `
                    -InformationAction Continue
            }
            $true | Should-BeTrue
        }
        It 'records Appx all-users enumeration' {
            $package = @(Get-AppxPackage -AllUsers -ErrorAction Stop)
            Write-Information "Get-AppxPackage -AllUsers: $($package.Count) packages" `
                -InformationAction Continue
            $package.Count | Should-BeGreaterThan 0
        }
    }
}
