Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"

        function New-Rule {
            param([hashtable] $Override = @{})
            $rule = @{
                name = 'Rule1'; class = 'residual'; templateKey = 'residual|Inbound'
                displayName = 'Rule One'; direction = 'Inbound'; action = 'Allow'
                enabled = $true; protocol = 'TCP'; localPort = '5353'; package = ''
                program = 'Any'; group = ''; packageFamilyName = ''; groupPackageName = ''; owner = ''
                ownerKind = 'none'; interfaceAlias = 'Any'; deviation = $null
                fields = [ordered]@{ Name = 'Rule1'; Enabled = 'True'; Protocol = 'TCP' }
            }
            foreach ($key in $Override.Keys) { $rule[$key] = $Override[$key] }
            if (-not $Override.ContainsKey('garbage')) {
                # The garbage data capture stores from the class definition.
                $rule.garbage = switch ($rule.class) {
                    'inbox' { @{ deletion = 'reportOnly'; checks = @('deviation', 'serviceExists') } }
                    'capability' { @{ deletion = 'candidate'; checks = @('duplicate', 'packageFamilyInstalled', 'groupVersionMatchesInstalled', 'ownerExists') } }
                    'guid-package' { @{ deletion = 'candidate'; checks = @('duplicate', 'groupPackageInstalled') } }
                    'hns' { @{ deletion = 'candidate'; checks = @('duplicate', 'interfaceExists', 'hnsNetworkExists') } }
                    default { @{ deletion = 'candidate'; checks = @('duplicate', 'programExists') } }
                }
            }
            $rule
        }
        function New-Snapshot {
            param([array] $Rules, [array] $Packages = @(), [array] $Mappings = @())
            @{ rules = $Rules; packages = $Packages; appContainerMappings = $Mappings
                interfaces = @(); services = @(); hnsNetworks = @()
            }
        }
        $script:exists = { param($Path) $true }
        $script:missing = { param($Path) $false }
    }

    Describe 'Get-NRGarbage duplicates' {
        It 'flags exact duplicates except the first' {
            $a = New-Rule @{ name = '{A}'; class = 'guid-package'; templateKey = 't1' }
            $b = New-Rule @{ name = '{B}'; class = 'guid-package'; templateKey = 't1'
                fields = [ordered]@{ Name = '{B}'; Enabled = 'True'; Protocol = 'TCP' }
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($a, $b)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items.Count | Should-Be 1
            $items[0].Signal | Should-Be 'exact-duplicate'
            $items[0].Name | Should-Be '{B}'
            $items[0].Confidence | Should-Be 'high'
            $items[0].Command | Should-Be "Remove-NetFirewallRule -Name '{B}'"
            $items[0].Reason | Should-Be (@(
                    "Deletion candidate: '{B}'"
                    '  DisplayName: Rule One'
                    "Duplicate counterpart: '{A}'"
                    '  DisplayName: Rule One'
                    'Identical in every field except the name'
                ) -join "`n")
        }
        It 'flags superseded versions in a template' {
            $old = New-Rule @{ name = '{A}'; class = 'guid-program'; templateKey = 't1'
                program = 'C:\App\1.0.0.0\app.exe'
                fields  = [ordered]@{ Name = '{A}'; Program = 'C:\App\1.0.0.0\app.exe' }
            }
            $new = New-Rule @{ name = '{B}'; class = 'guid-program'; templateKey = 't1'
                program = 'C:\App\2.0.0.0\app.exe'
                fields  = [ordered]@{ Name = '{B}'; Program = 'C:\App\2.0.0.0\app.exe' }
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($old, $new)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items.Count | Should-Be 1
            $items[0].Signal | Should-Be 'superseded-version'
            $items[0].Name | Should-Be '{A}'
        }
        It 'filters candidates by predicate after detection' {
            $a = New-Rule @{ name = '{A}'; class = 'guid-package'; templateKey = 't1'
                direction = 'Outbound'
            }
            $b = New-Rule @{ name = '{B}'; class = 'guid-package'; templateKey = 't1'
                direction = 'Inbound'
                fields    = [ordered]@{ Name = '{B}'; Enabled = 'True'; Protocol = 'TCP' }
            }
            $snapshot = New-Snapshot @($a, $b)
            @(Get-NRGarbage -Snapshot $snapshot -Match @{ direction = 'Inbound' } `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 1
            @(Get-NRGarbage -Snapshot $snapshot -Match @{ direction = 'Outbound' } `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
            @(Get-NRGarbage -Snapshot $snapshot -Match @{} `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 1
        }
        It 'does not flag inbox duplicates' {
            $a = New-Rule @{ name = 'Inbox1'; class = 'inbox'; templateKey = 't1' }
            $b = New-Rule @{ name = 'Inbox2'; class = 'inbox'; templateKey = 't1' }
            @(Get-NRGarbage -Snapshot (New-Snapshot @($a, $b)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
    }

    Describe 'Get-NRGarbage package signals' {
        It 'skips package signals when inventory is unknown' {
            $rule = New-Rule @{ class = 'capability'; packageFamilyName = 'Contoso.App_abcdefghijklm' }
            @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
        It 'flags missing family, missing package, and old version' {
            $cap = New-Rule @{ name = 'Cap'; class = 'capability'; templateKey = 't1'
                packageFamilyName = 'Gone.App_abcdefghijklm'
                fields            = [ordered]@{ Name = 'Cap'; Protocol = 'TCP' }
            }
            $gone = New-Rule @{ name = '{A}'; class = 'guid-package'; templateKey = 't2'
                groupPackageName = 'Gone.App'
                fields           = [ordered]@{ Name = '{A}'; Protocol = 'UDP' }
            }
            $old = New-Rule @{ name = '{B}'; class = 'guid-package'; templateKey = 't3'
                groupPackageName = 'Contoso.App'
                group            = '@{Contoso.App_1.0.0.0_x64__abcdefghijklmdefghijklm?ms-resource://x}'
                fields           = [ordered]@{ Name = '{B}'; Protocol = 'ICMP' }
            }
            $packages = @(@{ name = 'Contoso.App'; familyName = 'Contoso.App_abcdefghijklm'
                    fullName = 'Contoso.App_2.0.0.0_x64__abcdefghijklmdefghijklm'; version = '2.0.0.0'
                })
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($cap, $gone, $old) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            @($items.Signal | Sort-Object) |
                Should-BeCollection @('package-family-missing',
                    'package-missing', 'package-version-old')
        }
        It 'does not flag installed capability rules with SID-suffixed names' {
            $user = 'S-1-5-21-3060133473-1990824124-3245160750-1001'
            $raw = @{
                name = "Microsoft.WindowsCalculator_8wekyb3d8bbwe$user-Out-Allow-AllCapabilities"
                displayName = 'Calculator'; group = ''; enabled = $true
                direction = 'Outbound'; action = 'Allow'; profile = @('Any')
                owner = $user; packageFamilyName = 'Microsoft.WindowsCalculator_8wekyb3d8bbwe'
                program = 'Any'; package = ''; protocol = 'Any'
                localPort = @('Any'); remotePort = @('Any')
                remoteAddress = @('Any'); interfaceAlias = @('Any')
                service = 'Any'; fields = [ordered]@{ Enabled = 'True' }
            }
            $record = ConvertTo-NRRuleRecord -Raw $raw -InSystemDefaults $false
            $record.class = 'capability'; $record.templateKey = 'capability|Outbound|calculator'
            $record.garbage = @{ deletion = 'candidate'; checks = @('duplicate', 'packageFamilyInstalled', 'ownerExists') }
            $record.packageFamilyName |
                Should-Be 'Microsoft.WindowsCalculator_8wekyb3d8bbwe'
            $packages = @(@{ name = 'Microsoft.WindowsCalculator'
                    familyName    = 'Microsoft.WindowsCalculator_8wekyb3d8bbwe'
                    fullName = 'x'; version = '1.0.0.0'
                })
            @(Get-NRGarbage -Snapshot (New-Snapshot @($record) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
        It 'does not treat capability rules with different owners as duplicates' {
            $records = foreach ($owner in 'S-1-5-18', 'S-1-5-21-1-2-3-1001') {
                $raw = @{
                    name    = "Contoso.App_abcdefghijklm$owner-Out-Allow-AllCapabilities"
                    displayName = 'Contoso'; group = ''; enabled = $true
                    direction = 'Outbound'; action = 'Allow'; profile = @('Any')
                    owner = $owner; packageFamilyName = 'Contoso.App_abcdefghijklm'
                    program = 'Any'; package = ''; protocol = 'Any'
                    localPort = @('Any'); remotePort = @('Any')
                    remoteAddress = @('Any'); interfaceAlias = @('Any')
                    service = 'Any'
                    fields  = [ordered]@{ Enabled = 'True'; Owner = $owner }
                }
                $converted = ConvertTo-NRRuleRecord -Raw $raw -InSystemDefaults $false
                $converted.class = 'capability'
                $converted.garbage = @{ deletion = 'candidate'; checks = @('duplicate', 'packageFamilyInstalled', 'ownerExists') }
                $converted.templateKey = "capability|Outbound|$($converted.ownerKind)"
                $converted
            }
            $records[0].templateKey | Should-NotBe $records[1].templateKey
            $packages = @(@{ name = 'Contoso.App'; familyName = 'Contoso.App_abcdefghijklm'
                    fullName = 'x'; version = '1.0.0.0'
                })
            @(Get-NRGarbage -Snapshot (New-Snapshot @($records) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
        It 'runs only the package checks the garbage data selects' {
            $packages = @(@{ name = 'Contoso.App'; familyName = 'Contoso.App_abcdefghijklm'
                    fullName = 'x'; version = '2.0.0.0'
                })
            $group = '@{Contoso.App_1.0.0.0_x64__abcdefghijklm?ms-resource://x}'
            $versionOnly = New-Rule @{ name = 'Cap'; class = 'capability'; templateKey = 't1'
                packageFamilyName = 'Contoso.App_abcdefghijklm'; group = $group
                garbage = @{ deletion = 'candidate'; checks = @('groupVersionMatchesInstalled') }
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($versionOnly) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            @($items.Signal) | Should-BeCollection @('group-version-mismatch')
            $familyOnly = New-Rule @{ name = 'Cap'; class = 'capability'; templateKey = 't1'
                packageFamilyName = 'Contoso.App_abcdefghijklm'; group = $group
                garbage = @{ deletion = 'candidate'; checks = @('packageFamilyInstalled') }
            }
            @(Get-NRGarbage -Snapshot (New-Snapshot @($familyOnly) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
            $goneFamilyOnly = New-Rule @{ name = 'Cap'; class = 'capability'; templateKey = 't1'
                packageFamilyName = 'Gone.App_abcdefghijklm'
                garbage           = @{ deletion = 'candidate'; checks = @('packageFamilyInstalled') }
            }
            $goneItems = @(Get-NRGarbage -Snapshot (New-Snapshot @($goneFamilyOnly) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            @($goneItems.Signal) | Should-BeCollection @('package-family-missing')
            $goneVersionOnly = New-Rule @{ name = 'Cap'; class = 'capability'; templateKey = 't1'
                packageFamilyName = 'Gone.App_abcdefghijklm'
                garbage           = @{ deletion = 'candidate'; checks = @('groupVersionMatchesInstalled') }
            }
            @(Get-NRGarbage -Snapshot (New-Snapshot @($goneVersionOnly) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
            $noChecks = New-Rule @{ name = 'Cap'; class = 'capability'; templateKey = 't1'
                packageFamilyName = 'Gone.App_abcdefghijklm'
                garbage           = @{ deletion = 'candidate'; checks = @() }
            }
            @(Get-NRGarbage -Snapshot (New-Snapshot @($noChecks) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
        It 'shows the package SID in detail when no package name is recorded' {
            $a = New-Rule @{ name = '{A}'; class = 'guid-package'; templateKey = 't1'
                package = 'S-1-15-2-1-2-3'
            }
            $b = New-Rule @{ name = '{B}'; class = 'guid-package'; templateKey = 't1'
                package = 'S-1-15-2-1-2-3'
                fields  = [ordered]@{ Name = '{B}'; Enabled = 'True'; Protocol = 'TCP' }
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($a, $b)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items.Count | Should-Be 1
            $items[0].Detail | Should-MatchString 'package S-1-15-2-1-2-3'
            $c = New-Rule @{ name = '{C}'; class = 'guid-package'; templateKey = 't2'
                groupPackageName = 'Contoso.App'
            }
            $d = New-Rule @{ name = '{D}'; class = 'guid-package'; templateKey = 't2'
                groupPackageName = 'Contoso.App'
                fields           = [ordered]@{ Name = '{D}'; Enabled = 'True'; Protocol = 'TCP' }
            }
            $groupItems = @(Get-NRGarbage -Snapshot (New-Snapshot @($c, $d)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $groupItems.Count | Should-Be 1
            $groupItems[0].Detail | Should-MatchString 'package Contoso\.App'
        }
        It 'passes installed packages' {
            $cap = New-Rule @{ name = 'Cap'; class = 'capability'; templateKey = 't1'
                packageFamilyName = 'Contoso.App_abcdefghijklm'
            }
            $packages = @(@{ name = 'Contoso.App'; familyName = 'Contoso.App_abcdefghijklm'
                    fullName = 'x'; version = '2.0.0.0'
                })
            @(Get-NRGarbage -Snapshot (New-Snapshot @($cap) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
    }

    Describe 'Get-NRGarbage program, owner, interface, inbox' {
        It 'flags a missing program' {
            $rule = New-Rule @{ class = 'guid-program'; program = 'C:\Gone\app.exe' }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:missing -OwnerExists $script:exists)
            $items[0].Signal | Should-Be 'program-missing'
        }
        It 'does not flag Any program or existing program' {
            $any = New-Rule @{ name = 'A'; templateKey = 't1' }
            $there = New-Rule @{ name = 'B'; templateKey = 't2'; class = 'guid-program'
                program = 'C:\App\app.exe'
                fields  = [ordered]@{ Name = 'B'; Protocol = 'UDP' }
            }
            @(Get-NRGarbage -Snapshot (New-Snapshot @($any, $there)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
        It 'flags a missing owner SID' {
            $rule = New-Rule @{ class = 'capability'; ownerKind = 'user'
                owner = 'S-1-5-21-1-2-3-1001'
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:exists -OwnerExists $script:missing)
            $items[0].Signal | Should-Be 'owner-missing'
        }
        It 'flags a missing HNS interface only when interfaces are known' {
            $rule = New-Rule @{ class = 'hns'; interfaceAlias = 'vEthernet (Gone)' }
            $known = @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists `
                    -InterfaceAlias @('vEthernet (Default Switch)'))
            $known[0].Signal | Should-Be 'interface-missing'
            @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
            $rule.interfaceAlias = 'vEthernet (Gone),vEthernet (Default Switch)'
            @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists `
                    -InterfaceAlias @('vEthernet (Default Switch)')).Count |
                Should-Be 0
            $rule.interfaceAlias = 'Any,vEthernet (Gone)'
            @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists `
                    -InterfaceAlias @('vEthernet (Default Switch)')).Count |
                Should-Be 0
            $rule.interfaceAlias = 'vEthernet (Gone),vEthernet (AlsoGone)'
            $allMissing = @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists `
                    -InterfaceAlias @('vEthernet (Default Switch)'))
            $allMissing[0].Signal | Should-Be 'interface-missing'
        }
        It 'reports baseline deviation unless the deviation declaration is realized' {
            $rule = New-Rule @{ class = 'inbox'; policyId = 'inbox'
                deviation = [pscustomobject]@{ EnabledDiffers = $true }
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items[0].Signal | Should-Be 'baseline-deviation'
            $items[0].Command | Should-Be ''
            $items[0].Declaration.kind | Should-Be 'deviation'
            $items[0].Declaration.policy | Should-Be 'inbox'
            $items[0].Declaration.name | Should-Be 'Rule1'
            $items[0].Declaration.enabled | Should-BeTrue
            Format-NRGarbage -Item $items | Should-MatchString (
                'Declare: \{"kind":"deviation","policy":"inbox","name":"Rule1","enabled":true\}')
            $realized = @([ordered]@{ kind = 'deviation'; policy = 'inbox'
                    name = 'Rule1'; enabled = $true
                })
            @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -Deviation $realized `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
            $notRealized = @([ordered]@{ kind = 'deviation'; policy = 'inbox'
                    name = 'Rule1'; enabled = $false
                })
            @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -Deviation $notRealized `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 1
            $other = @([ordered]@{ kind = 'deviation'; policy = 'inbox'
                    name = 'Other'; enabled = $true
                })
            @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -Deviation $other `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 1
            $rule.service = 'GoneService'
            $snapshot = New-Snapshot @($rule)
            $snapshot.services = @('OtherService')
            $remaining = @(Get-NRGarbage -Snapshot $snapshot -Deviation $realized `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            @($remaining.Signal) | Should-BeCollection @('service-missing')
        }
    }

    Describe 'Format-NRGarbage' {
        It 'formats text, commands, and empty' {
            $rule = New-Rule @{ class = 'guid-program'; program = 'C:\Gone\app.exe'
                group = 'Contoso Group'
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:missing -OwnerExists $script:exists)
            $items[0].Declaration.kind | Should-Be 'accepted'
            $items[0].Declaration.signal | Should-Be 'program-missing'
            Format-NRGarbage -Item $items | Should-MatchString 'program-missing'
            Format-NRGarbage -Item $items |
                Should-MatchString 'Rule One; Inbound Allow enabled TCP 5353; group Contoso Group'
            Format-NRGarbage -Item $items | Should-MatchString (
                'Declare: \{"kind":"accepted","templateKey":"residual\|Inbound","signal":"program-missing"\}')
            Format-NRGarbage -Item $items -Commands |
                Should-NotMatchString 'Declare:'
            Format-NRGarbage -Item $items -Commands | Should-Be (@(
                    '# [high] program-missing; Rule One; Inbound Allow enabled TCP 5353; group Contoso Group; C:\Gone\app.exe'
                    "#   Program 'C:\Gone\app.exe' does not exist"
                    "Remove-NetFirewallRule -Name 'Rule1'"
                ) -join "`n")
            Format-NRGarbage -Item @() | Should-Be 'No garbage candidates.'
            Format-NRGarbage -Item @() -Commands | Should-Be ''
        }
        It 'aggregates signals into one comment before the command' {
            $rule = New-Rule @{ name = '{A}'; class = 'guid-program'
                displayName = ''; enabled = $false; localPort = ''
                program = 'C:\App\1.0.0.0\app.exe'
                fields  = [ordered]@{ Name = '{A}'; Program = 'C:\App\1.0.0.0\app.exe' }
            }
            $newer = New-Rule @{ name = '{B}'; class = 'guid-program'
                program = 'C:\App\2.0.0.0\app.exe'
                fields  = [ordered]@{ Name = '{B}'; Program = 'C:\App\2.0.0.0\app.exe' }
            }
            $onlyOldMissing = { param($Path) $Path -notlike '*1.0.0.0*' }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($rule, $newer)) `
                    -ProgramExists $onlyOldMissing -OwnerExists $script:exists)
            $commands = Format-NRGarbage -Item $items -Commands
            @($commands -split "`n" | Where-Object {
                    $_ -like 'Remove-NetFirewallRule*' }).Count | Should-Be 1
            $commands | Should-Be (@(
                    '# [medium/high] superseded-version, program-missing; Inbound Allow disabled TCP; C:\App\1.0.0.0\app.exe'
                    "#   Deletion candidate: '{A}'"
                    "#   Newest counterpart: '{B}'"
                    '#     DisplayName: Rule One'
                    '#   Template has 2 instances'
                    "#   Program 'C:\App\1.0.0.0\app.exe' does not exist"
                    "Remove-NetFirewallRule -Name '{A}'"
                ) -join "`n")
        }
        It 'shows the package when there is no program' {
            $rule = New-Rule @{ name = 'Cap'; class = 'capability'
                packageFamilyName = 'Contoso.App_abcdefghijklm'; ownerKind = 'user'
                groupPackageName = 'Contoso.App'; package = 'S-1-15-2-1'
                owner = 'S-1-5-21-0-0-0-9999'
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:exists -OwnerExists $script:missing)
            $items[0].Detail | Should-Be (
                'Rule One; Inbound Allow enabled TCP 5353; package Contoso.App_abcdefghijklm')
        }
        It 'falls back to the package SID, then to no target' {
            $bySid = New-Rule @{ name = 'Cap'; class = 'capability'
                package = 'S-1-15-2-1'; ownerKind = 'user'
                owner = 'S-1-5-21-0-0-0-9999'
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($bySid)) `
                    -ProgramExists $script:exists -OwnerExists $script:missing)
            $items[0].Detail | Should-MatchString 'package S-1-15-2-1'
            $bare = New-Rule @{ name = 'Cap'; class = 'capability'
                ownerKind = 'user'; owner = 'S-1-5-21-0-0-0-9999'
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($bare)) `
                    -ProgramExists $script:exists -OwnerExists $script:missing)
            $items[0].Detail | Should-Be 'Rule One; Inbound Allow enabled TCP 5353'
        }
        It 'emits each removal command once across signals' {
            $items = @(
                [pscustomobject]@{ Command = "Remove-NetFirewallRule -Name 'A'" }
                [pscustomobject]@{ Command = "Remove-NetFirewallRule -Name 'B'" }
                [pscustomobject]@{ Command = "Remove-NetFirewallRule -Name 'A'" }
                [pscustomobject]@{ Command = '' }
            )
            Format-NRGarbage -Item $items -Commands | Should-Be (
                "Remove-NetFirewallRule -Name 'A'`n" +
                "Remove-NetFirewallRule -Name 'B'")
            $detailed = @(
                [pscustomobject]@{ Command = "Remove-NetFirewallRule -Name 'A'"
                    Confidence = 'high'; Signal = 'one'; Reason = 'first'
                    Detail                 = 'First detail'
                }
                [pscustomobject]@{ Command = "Remove-NetFirewallRule -Name 'A'"
                    Confidence = 'low'; Signal = 'two'; Reason = 'second'
                    Detail                 = 'Second detail'
                }
            )
            Format-NRGarbage -Item $detailed -Commands | Should-Be (@(
                    '# [high/low] one, two; First detail'
                    '#   first'
                    '#   second'
                    "Remove-NetFirewallRule -Name 'A'"
                ) -join "`n")
            $mixed = @(
                [pscustomobject]@{ Command = "Remove-NetFirewallRule -Name 'A'" }
                $detailed[0]
            )
            Format-NRGarbage -Item $mixed -Commands |
                Should-Be "Remove-NetFirewallRule -Name 'A'"
        }
    }

    Describe 'Get-NRGarbage boundaries' {
        It 'flags an exact duplicate copy even when the first is reportOnly' {
            $single = New-Rule
            @(Get-NRGarbage -Snapshot (New-Snapshot @($single)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
            $inbox = New-Rule @{ name = 'Inbox'; class = 'inbox'; templateKey = 't1' }
            $other = New-Rule @{ name = 'Other'; class = 'residual'; templateKey = 't1'
                fields = [ordered]@{ Name = 'Other'; Enabled = 'True'; Protocol = 'TCP' }
            }
            @(Get-NRGarbage -Snapshot (New-Snapshot @($inbox, $other)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 1
        }
        It 'escapes quotes in removal commands' {
            $rule = New-Rule @{ name = "O'Brien"; class = 'guid-program'
                program = 'C:\Gone\app.exe'
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:missing -OwnerExists $script:exists)
            $items[0].Command | Should-Be "Remove-NetFirewallRule -Name 'O''Brien'"
        }
        It 'does not flag an equal package version' {
            $rule = New-Rule @{ name = '{A}'; class = 'guid-package'
                groupPackageName = 'Contoso.App'
                group            = '@{Contoso.App_2.0.0.0_x64__abcdefghijklmdefghijklm?ms-resource://x}'
            }
            $packages = @(@{ name = 'Contoso.App'; familyName = 'Contoso.App_abcdefghijklm'
                    fullName = 'x'; version = '2.0.0.0'
                })
            @(Get-NRGarbage -Snapshot (New-Snapshot @($rule) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
        It 'does not flag system owner or Any interface' {
            $cap = New-Rule @{ name = 'Cap'; class = 'capability'; templateKey = 't1'
                ownerKind = 'system'; owner = 'S-1-5-18'
            }
            $hns = New-Rule @{ name = 'Hns'; class = 'hns'; templateKey = 't2'
                interfaceAlias = 'Any'
                fields         = [ordered]@{ Name = 'Hns'; Protocol = 'UDP' }
            }
            @(Get-NRGarbage -Snapshot (New-Snapshot @($cap, $hns)) `
                    -ProgramExists $script:exists -OwnerExists $script:missing `
                    -InterfaceAlias @('vEthernet (Default Switch)')).Count |
                Should-Be 0
        }
        It 'joins multiple formatted items with newlines' {
            $a = New-Rule @{ name = 'A'; class = 'guid-program'; templateKey = 't1'
                program = 'C:\Gone\a.exe'
            }
            $b = New-Rule @{ name = 'B'; class = 'guid-program'; templateKey = 't2'
                program = 'C:\Gone\b.exe'
                fields  = [ordered]@{ Name = 'B'; Protocol = 'UDP' }
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($a, $b)) `
                    -ProgramExists $script:missing -OwnerExists $script:exists)
            $text = Format-NRGarbage -Item $items
            $text -is [string] | Should-BeTrue
            ($text -split "`n").Count | Should-Be 6
        }
    }

    Describe 'Get-NRGarbage more boundaries' {
        It 'does not flag template group headed by inbox with distinct fields' {
            $inbox = New-Rule @{ name = 'Inbox'; class = 'inbox'; templateKey = 't1' }
            $other = New-Rule @{ name = 'Other'; class = 'residual'; templateKey = 't1'
                fields = [ordered]@{ Name = 'Other'; Protocol = 'UDP' }
            }
            @(Get-NRGarbage -Snapshot (New-Snapshot @($inbox, $other)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
        It 'does not flag missing program for capability class' {
            $rule = New-Rule @{ class = 'capability'; program = 'C:\Gone\app.exe' }
            @(Get-NRGarbage -Snapshot (New-Snapshot @($rule)) `
                    -ProgramExists $script:missing -OwnerExists $script:exists).Count |
                Should-Be 0
        }
    }

    Describe 'Get-NRGarbage version fallback and default checks' {
        It 'treats a rule without a version as oldest in its template' {
            $old = New-Rule @{ name = '{A}'; class = 'guid-program'; templateKey = 't1'
                program = 'C:\App\app.exe'
                fields  = [ordered]@{ Name = '{A}'; Program = 'C:\App\app.exe' }
            }
            $new = New-Rule @{ name = '{B}'; class = 'guid-program'; templateKey = 't1'
                program = 'C:\App\2.0.0.0\app.exe'
                fields  = [ordered]@{ Name = '{B}'; Program = 'C:\App\2.0.0.0\app.exe' }
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($old, $new)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items.Count | Should-Be 1
            $items[0].Signal | Should-Be 'superseded-version'
            $items[0].Name | Should-Be '{A}'
        }
        It 'uses the real filesystem check by default' {
            # The default SID check is Windows-only (SecurityIdentifier.Translate
            # throws on other platforms, so its success branch is unreachable
            # here); it is exercised on the real machine, and injected here.
            $gone = New-Rule @{ name = '{A}'; class = 'guid-program'; templateKey = 't1'
                program = 'C:\PSNetRulesNoSuchDir\app.exe'
            }
            $cap = New-Rule @{ name = 'Cap'; class = 'capability'; templateKey = 't2'
                packageFamilyName = 'Contoso.App_abcdefghijklm'; ownerKind = 'user'
                owner  = 'S-1-5-21-0-0-0-9999'
                fields = [ordered]@{ Name = 'Cap'; Protocol = 'UDP' }
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($gone, $cap)) `
                    -OwnerExists $script:missing)
            @($items.Signal | Sort-Object) |
                Should-BeCollection @('owner-missing', 'program-missing')
        }
    }

    Describe 'Get-NRGarbage package group signals' {
        It 'flags group version mismatch but not capability and GUID forms as duplicates' {
            $cap = New-Rule @{ name = 'Contoso.App_abcdefghijklmS-1-5-18-Out-Allow-AllCapabilities'
                class = 'capability'; templateKey = 't1'; direction = 'Outbound'
                packageFamilyName   = 'Contoso.App_abcdefghijklm'
                group               = '@{Contoso.App_1.0.0.0_x64__abcdefghijklmdefghijklm?ms-resource://x}'
                fields              = [ordered]@{ Name = 'cap'; Protocol = 'TCP' }
            }
            $guid = New-Rule @{ name = '{A}'; class = 'guid-package'; templateKey = 't2'
                direction = 'Outbound'; groupPackageName = 'Contoso.App'
                group  = '@{Contoso.App_2.0.0.0_x64__abcdefghijklmdefghijklm?ms-resource://x}'
                fields = [ordered]@{ Name = '{A}'; Protocol = 'UDP' }
            }
            $package = @([pscustomobject]@{ name = 'Contoso.App'
                    familyName = 'Contoso.App_abcdefghijklm'; version = '2.0.0.0'
                })
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($cap, $guid) $package) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            @($items.Signal | Sort-Object) |
                Should-BeCollection @('group-version-mismatch')
        }
        It 'does not flag matching group version' {
            $cap = New-Rule @{ name = 'Cap'; class = 'capability'; templateKey = 't1'
                direction = 'Inbound'; packageFamilyName = 'Contoso.App_abcdefghijklm'
                group  = '@{Contoso.App_2.0.0.0_x64__abcdefghijklmdefghijklm?ms-resource://x}'
                fields = [ordered]@{ Name = 'cap'; Protocol = 'TCP' }
            }
            $guid = New-Rule @{ name = '{A}'; class = 'guid-package'; templateKey = 't2'
                direction = 'Outbound'; groupPackageName = 'Contoso.App'
                group  = '@{Contoso.App_2.0.0.0_x64__abcdefghijklmdefghijklm?ms-resource://x}'
                fields = [ordered]@{ Name = '{A}'; Protocol = 'UDP' }
            }
            $package = @([pscustomobject]@{ name = 'Contoso.App'
                    familyName = 'Contoso.App_abcdefghijklm'; version = '2.0.0.0'
                })
            @(Get-NRGarbage -Snapshot (New-Snapshot @($cap, $guid) $package) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
    }
    Describe 'Get-NRGarbage superseded without version and unknown origin' {
        It 'reports duplication without claiming a newest when versions tie' {
            $a = New-Rule @{ name = 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'
                class = 'capability'; templateKey = 't1'; direction = 'Outbound'
                packageFamilyName = 'Contoso.App_abcdefghijklm'; group = 'Microsoft 365 (Office)'
                displayName       = 'Microsoft 365 (Office)'
                fields            = [ordered]@{ Name = 'a'; Group = 'Microsoft 365 (Office)' }
            }
            $b = New-Rule @{ name = 'Contoso.App_abcdefghijklmS-1-5-21-1-2-3-1001-Out-Allow-AllCapabilities'
                class = 'capability'; templateKey = 't1'; direction = 'Outbound'
                packageFamilyName = 'Contoso.App_abcdefghijklm'; group = 'Copilot'
                displayName       = 'Copilot'
                fields            = [ordered]@{ Name = 'b'; Group = 'Copilot' }
            }
            $packages = @(@{ name = 'Contoso.App'
                    familyName    = 'Contoso.App_abcdefghijklm'
                    fullName = 'x'; version = '1.0.0.0'
                })
            $mappings = @(@{ moniker = 'Contoso.Other_abcdefghijklm'; displayName = 'Decoy' }
                @{ moniker = 'Contoso.App_abcdefghijklm'; displayName = 'Copilot' }
                @{ moniker = 'Contoso.App_abcdefghijklm'; displayName = 'Later' })
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($a, $b) $packages $mappings) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items.Count | Should-Be 2
            @($items.Name) | Should-BeCollection @($a.name, $b.name)
            @($items.Signal | Select-Object -Unique) |
                Should-BeCollection @('superseded-version')
            $reason = @(
                "Duplicate instance: 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'"
                '  DisplayName: Microsoft 365 (Office)'
                '  Group: Microsoft 365 (Office)'
                "Duplicate instance: 'Contoso.App_abcdefghijklmS-1-5-21-1-2-3-1001-Out-Allow-AllCapabilities'"
                '  DisplayName: Copilot'
                '  Group: Copilot'
                "AppContainer mapping DisplayName: 'Copilot' for moniker 'Contoso.App_abcdefghijklm'"
                'Template has 2 instances with no version to order them. Choose 1 instance to keep; in garbage -Commands, uncomment exactly 1 deletion command.'
            ) -join "`n"
            @($items.Reason | Select-Object -Unique) | Should-BeCollection @($reason)
            $command = @(
                "# Remove-NetFirewallRule -Name 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'"
                "# Remove-NetFirewallRule -Name 'Contoso.App_abcdefghijklmS-1-5-21-1-2-3-1001-Out-Allow-AllCapabilities'"
            ) -join "`n"
            @($items.Command | Select-Object -Unique) | Should-BeCollection @($command)
            Format-NRGarbage -Item $items | Should-Be (@(
                    '[medium] superseded-version Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities - Microsoft 365 (Office); Outbound Allow enabled TCP 5353; group Microsoft 365 (Office); package Contoso.App_abcdefghijklm'
                    "  Duplicate instance: 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'"
                    '    DisplayName: Microsoft 365 (Office)'
                    '    Group: Microsoft 365 (Office)'
                    "  Duplicate instance: 'Contoso.App_abcdefghijklmS-1-5-21-1-2-3-1001-Out-Allow-AllCapabilities'"
                    '    DisplayName: Copilot'
                    '    Group: Copilot'
                    "  AppContainer mapping DisplayName: 'Copilot' for moniker 'Contoso.App_abcdefghijklm'"
                    '  Template has 2 instances with no version to order them. Choose 1 instance to keep; in garbage -Commands, uncomment exactly 1 deletion command.'
                    '  Declare: {"kind":"accepted","templateKey":"t1","signal":"superseded-version"}'
                    '[medium] superseded-version Contoso.App_abcdefghijklmS-1-5-21-1-2-3-1001-Out-Allow-AllCapabilities - Copilot; Outbound Allow enabled TCP 5353; group Copilot; package Contoso.App_abcdefghijklm'
                    "  Duplicate instance: 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'"
                    '    DisplayName: Microsoft 365 (Office)'
                    '    Group: Microsoft 365 (Office)'
                    "  Duplicate instance: 'Contoso.App_abcdefghijklmS-1-5-21-1-2-3-1001-Out-Allow-AllCapabilities'"
                    '    DisplayName: Copilot'
                    '    Group: Copilot'
                    "  AppContainer mapping DisplayName: 'Copilot' for moniker 'Contoso.App_abcdefghijklm'"
                    '  Template has 2 instances with no version to order them. Choose 1 instance to keep; in garbage -Commands, uncomment exactly 1 deletion command.'
                    '  Declare: {"kind":"accepted","templateKey":"t1","signal":"superseded-version"}'
                ) -join "`n")
            $commands = @(
                '# [medium] superseded-version; 2 duplicate instances; choose 1 to keep'
                "#   Duplicate instance: 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'"
                '#     DisplayName: Microsoft 365 (Office)'
                '#     Group: Microsoft 365 (Office)'
                "#   Duplicate instance: 'Contoso.App_abcdefghijklmS-1-5-21-1-2-3-1001-Out-Allow-AllCapabilities'"
                '#     DisplayName: Copilot'
                '#     Group: Copilot'
                "#   AppContainer mapping DisplayName: 'Copilot' for moniker 'Contoso.App_abcdefghijklm'"
                '#   Template has 2 instances with no version to order them. Choose 1 instance to keep; uncomment exactly 1 deletion command below.'
                "# Remove-NetFirewallRule -Name 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'"
                "# Remove-NetFirewallRule -Name 'Contoso.App_abcdefghijklmS-1-5-21-1-2-3-1001-Out-Allow-AllCapabilities'"
            ) -join "`n"
            Format-NRGarbage -Item $items -Commands | Should-Be $commands
            $matched = @(Get-NRGarbage -Snapshot (New-Snapshot @($a, $b) $packages $mappings) `
                    -Match @{ displayNameRegex = '^Copilot$' } `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $matched.Count | Should-Be 1
            $matched[0].Name | Should-Be $b.name
            $matched[0].Reason | Should-Be $reason
            $matched[0].Command | Should-Be $command
            Format-NRGarbage -Item $matched -Commands | Should-Be $commands
            $items[1].Detail | Should-MatchString 'group Copilot'
            $reason | Should-NotMatchString 'Deletion candidate|newest'
        }
        It 'names every duplicate instance, with group when present' {
            $families = @{ '{A}' = 'Contoso.A_abcdefghijklm'
                '{B}' = 'Contoso.B_abcdefghijklm'; '{C}' = 'Contoso.A_abcdefghijklm'
            }
            $rules = foreach ($name in '{A}', '{B}', '{C}') {
                New-Rule @{ name = $name; class = 'guid-program'; templateKey = 't1'
                    group             = if ($name -eq '{B}') { 'Group B' } else { '' }
                    packageFamilyName = $families[$name]
                    fields            = [ordered]@{ Name = $name; Protocol = $name }
                }
            }
            $mappings = @(@{ moniker = 'Contoso.A_abcdefghijklm'; displayName = 'Alpha' }
                @{ moniker = 'Contoso.B_abcdefghijklm'; displayName = 'Beta' })
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($rules) @() $mappings) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items.Count | Should-Be 3
            @($items.Name) | Should-BeCollection @('{A}', '{B}', '{C}')
            $reason = @(
                "Duplicate instance: '{A}'"
                '  DisplayName: Rule One'
                "Duplicate instance: '{B}'"
                '  DisplayName: Rule One'
                '  Group: Group B'
                "Duplicate instance: '{C}'"
                '  DisplayName: Rule One'
                "AppContainer mapping DisplayName: 'Alpha' for moniker 'Contoso.A_abcdefghijklm'"
                "AppContainer mapping DisplayName: 'Beta' for moniker 'Contoso.B_abcdefghijklm'"
                'Template has 3 instances with no version to order them. Choose 1 instance to keep; in garbage -Commands, uncomment exactly 2 deletion commands.'
            ) -join "`n"
            @($items.Reason | Select-Object -Unique) | Should-BeCollection @($reason)
            $command = @(
                "# Remove-NetFirewallRule -Name '{A}'"
                "# Remove-NetFirewallRule -Name '{B}'"
                "# Remove-NetFirewallRule -Name '{C}'"
            ) -join "`n"
            @($items.Command | Select-Object -Unique) | Should-BeCollection @($command)
            Format-NRGarbage -Item $items -Commands | Should-Be (@(
                    '# [medium] superseded-version; 3 duplicate instances; choose 1 to keep'
                    "#   Duplicate instance: '{A}'"
                    '#     DisplayName: Rule One'
                    "#   Duplicate instance: '{B}'"
                    '#     DisplayName: Rule One'
                    '#     Group: Group B'
                    "#   Duplicate instance: '{C}'"
                    '#     DisplayName: Rule One'
                    "#   AppContainer mapping DisplayName: 'Alpha' for moniker 'Contoso.A_abcdefghijklm'"
                    "#   AppContainer mapping DisplayName: 'Beta' for moniker 'Contoso.B_abcdefghijklm'"
                    '#   Template has 3 instances with no version to order them. Choose 1 instance to keep; uncomment exactly 2 deletion commands below.'
                    "# Remove-NetFirewallRule -Name '{A}'"
                    "# Remove-NetFirewallRule -Name '{B}'"
                    "# Remove-NetFirewallRule -Name '{C}'"
                ) -join "`n")
        }
        It 'keeps reportOnly duplicate instances out of deletion commands' {
            $candidate = New-Rule @{ name = "O'Brien"; templateKey = 't1'
                packageFamilyName = 'Contoso.App_abcdefghijklm'
                fields            = [ordered]@{ Name = "O'Brien"; Protocol = 'TCP' }
            }
            $reportOnly = New-Rule @{ name = '{B}'; templateKey = 't1'
                packageFamilyName = 'Contoso.App_abcdefghijklm'
                garbage           = @{ deletion = 'reportOnly'; checks = @('duplicate') }
                fields            = [ordered]@{ Name = '{B}'; Protocol = 'UDP' }
            }
            $mappings = @(@{ moniker = 'Contoso.App_abcdefghijklm'; displayName = '' }
                @{ moniker = 'Contoso.Other_abcdefghijklm'; displayName = 'Decoy' })
            $items = @(Get-NRGarbage `
                    -Snapshot (New-Snapshot @($candidate, $reportOnly) @() $mappings) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items.Count | Should-Be 2
            ($items | Where-Object Name -EQ "O'Brien").Command |
                Should-Be "# Remove-NetFirewallRule -Name 'O''Brien'"
            ($items | Where-Object Name -EQ '{B}').Command | Should-Be ''
            @($items.Reason | Select-Object -Unique) | Should-BeCollection @(@(
                    "Duplicate instance: 'O'Brien'"
                    '  DisplayName: Rule One'
                    "Duplicate instance: '{B}'"
                    '  DisplayName: Rule One'
                    'Template has 2 instances with no version to order them. ReportOnly instances have no deletion command; in garbage -Commands, uncomment deletion commands only for instances to remove.'
                ) -join "`n")
            Format-NRGarbage -Item $items -Commands | Should-Be (@(
                    '# [medium] superseded-version; 2 duplicate instances'
                    "#   Duplicate instance: 'O'Brien'"
                    '#     DisplayName: Rule One'
                    "#   Duplicate instance: '{B}'"
                    '#     DisplayName: Rule One'
                    '#   Template has 2 instances with no version to order them. ReportOnly instances have no deletion command; uncomment deletion commands only for instances to remove below.'
                    "# Remove-NetFirewallRule -Name 'O''Brien'"
                ) -join "`n")
            $candidate.garbage = @{ deletion = 'reportOnly'; checks = @('duplicate') }
            $reportOnlyItems = @(Get-NRGarbage `
                    -Snapshot (New-Snapshot @($candidate, $reportOnly) @() $mappings) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $reportOnlyItems.Count | Should-Be 2
            @($reportOnlyItems.Command | Select-Object -Unique) |
                Should-BeCollection @('')
            @($reportOnlyItems.Reason | Select-Object -Unique) |
                Should-BeCollection @(@(
                        "Duplicate instance: 'O'Brien'"
                        '  DisplayName: Rule One'
                        "Duplicate instance: '{B}'"
                        '  DisplayName: Rule One'
                        'Template has 2 instances with no version to order them. ReportOnly instances have no deletion command.'
                    ) -join "`n")
            Format-NRGarbage -Item $reportOnlyItems -Commands | Should-Be ''
        }
        It 'claims a newest only when a version orders the instances' {
            $old = New-Rule @{ name = '{A}'; class = 'guid-program'; templateKey = 't1'
                program = 'C:\App\1.0.0.0\app.exe'
                fields  = [ordered]@{ Name = '{A}'; Program = 'C:\App\1.0.0.0\app.exe' }
            }
            $new = New-Rule @{ name = '{B}'; class = 'guid-program'; templateKey = 't1'
                program = 'C:\App\2.0.0.0\app.exe'
                fields  = [ordered]@{ Name = '{B}'; Program = 'C:\App\2.0.0.0\app.exe' }
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($old, $new)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items[0].Reason | Should-Be (@(
                    "Deletion candidate: '{A}'"
                    '  DisplayName: Rule One'
                    "Newest counterpart: '{B}'"
                    '  DisplayName: Rule One'
                    'Template has 2 instances'
                ) -join "`n")
        }
        It 'names one newest when the top version is tied' {
            $rules = foreach ($pair in @(@('{A}', '1.0.0.0'), @('{B}', '2.0.0.0'), @('{C}', '2.0.0.0'))) {
                New-Rule @{ name = $pair[0]; class = 'guid-program'; templateKey = 't1'
                    program = "C:\App\$($pair[1])\app.exe"
                    fields  = [ordered]@{ Name = $pair[0]; Protocol = $pair[0]
                        Program = "C:\App\$($pair[1])\app.exe"
                    }
                }
            }
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($rules)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items.Count | Should-Be 1
            $items[0].Reason | Should-Be (@(
                    "Deletion candidate: '{A}'"
                    '  DisplayName: Rule One'
                    "Newest counterpart: '{B}'"
                    '  DisplayName: Rule One'
                    "Newest counterpart: '{C}'"
                    '  DisplayName: Rule One'
                    'Template has 3 instances'
                ) -join "`n")
        }
        It 'reports unknown origin at low confidence unless declared' {
            $rule = New-Rule @{ name = 'windows_ie_ac_001-Out-Allow-AllCapabilities'
                class = 'capability'; templateKey = 't-ie'; direction = 'Outbound'
                packageFamilyName    = 'windows_ie_ac_001'
                fields               = [ordered]@{ Name = 'ie'; Protocol = 'Any' }
            }
            $packages = @(@{ name = 'Contoso.App'
                    familyName    = 'Contoso.App_abcdefghijklm'
                    fullName = 'x'; version = '1.0.0.0'
                })
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($rule) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items.Count | Should-Be 1
            $items[0].Signal | Should-Be 'package-family-unknown-origin'
            $items[0].Confidence | Should-Be 'low'
            $items[0].Reason | Should-Be "'windows_ie_ac_001' is not a package family name; origin unknown"
            @(Get-NRGarbage -Snapshot (New-Snapshot @($rule) $packages) `
                    -AcceptedKey @("t-ie / package-family-unknown-origin") `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
            @(Get-NRGarbage -Snapshot (New-Snapshot @($rule) $packages) `
                    -AcceptedKey @("t-ie / service-missing") `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 1
            $empty = New-Rule @{ name = 'Empty-Out-Allow-AllCapabilities'
                class = 'capability'; templateKey = 't-empty'; direction = 'Outbound'
                packageFamilyName     = ''
                fields                = [ordered]@{ Name = 'empty'; Protocol = 'Any' }
            }
            $emptyItems = @(Get-NRGarbage -Snapshot (New-Snapshot @($empty) $packages) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $emptyItems.Count | Should-Be 1
            $emptyItems[0].Signal | Should-Be 'package-family-unknown-origin'
            $emptyItems[0].Reason | Should-Be 'PackageFamilyName is empty; origin unknown'
            @(Get-NRGarbage -Snapshot (New-Snapshot @($empty) $packages) `
                    -AcceptedKey @("t-empty / package-family-unknown-origin") `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
        It 'uses AppContainer monikers as garbage judging material' {
            $packages = @(@{ name = 'Contoso.App'
                    familyName    = 'Contoso.App_abcdefghijklm'
                    fullName = 'x'; version = '1.0.0.0'
                })
            $gone = New-Rule @{ name = 'Gone-Out-Allow-AllCapabilities'
                class = 'capability'; templateKey = 't-gone'; direction = 'Outbound'
                packageFamilyName    = 'Microsoft.Copilot_8wekyb3d8bbwe'
                fields               = [ordered]@{ Name = 'gone'; Protocol = 'Any' }
            }
            $ie = New-Rule @{ name = 'windows_ie_ac_001-Out-Allow-AllCapabilities'
                class = 'capability'; templateKey = 't-ie2'; direction = 'Outbound'
                packageFamilyName  = 'windows_ie_ac_001'
                fields             = [ordered]@{ Name = 'ie2'; Protocol = 'TCP' }
            }
            $mappings = @(@{ moniker = 'windows_ie_ac_001'; displayName = '' }
                @{ moniker = 'Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe'; displayName = 'Copilot' })
            $items = @(Get-NRGarbage -Snapshot (New-Snapshot @($gone, $ie) $packages $mappings) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $items.Count | Should-Be 2
            $goneItem = @($items | Where-Object Signal -EQ 'package-family-missing')[0]
            $goneItem.Confidence | Should-Be 'high'
            $goneItem.Reason | Should-MatchString 'no AppContainer moniker for capture user'
            $ieItem = @($items | Where-Object Signal -EQ 'package-family-unknown-origin')[0]
            $ieItem.Confidence | Should-Be 'medium'
            $ieItem.Reason | Should-MatchString 'AppContainer moniker present for capture user'
            $withMoniker = @(Get-NRGarbage -Snapshot (New-Snapshot @($gone) $packages @(
                        @{ moniker = 'Microsoft.Copilot_8wekyb3d8bbwe'; displayName = 'Copilot' })) `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $withMoniker[0].Confidence | Should-Be 'medium'
            $bare = New-Snapshot @($gone) $packages; $bare.appContainerMappings = @()
            $bareItems = @(Get-NRGarbage -Snapshot $bare `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            $bareItems[0].Confidence | Should-Be 'high'
            $bareItems[0].Reason | Should-NotMatchString 'AppContainer'
        }
    }
    Describe 'accepted garbage signals' {
        It 'suppresses every accepted garbage signal after detection' {
            $rules = @(
                (New-Rule @{ name = 'Exact-A'; class = 'guid-package'; templateKey = 't-exact' })
                (New-Rule @{ name = 'Exact-B'; class = 'guid-package'; templateKey = 't-exact'
                    fields = [ordered]@{ Name = 'Exact-B'; Enabled = 'True'; Protocol = 'TCP' }
                })
                (New-Rule @{ name = 'Old'; class = 'guid-program'; templateKey = 't-super'
                    program = 'C:\App\1.0.0.0\app.exe'
                    fields  = [ordered]@{ Name = 'Old'; Program = 'C:\App\1.0.0.0\app.exe' }
                })
                (New-Rule @{ name = 'New'; class = 'guid-program'; templateKey = 't-super'
                    program = 'C:\App\2.0.0.0\app.exe'
                    fields  = [ordered]@{ Name = 'New'; Program = 'C:\App\2.0.0.0\app.exe' }
                })
                (New-Rule @{ name = 'Service'; class = 'inbox'; templateKey = 't-service'
                    service = 'GoneService'
                    fields  = [ordered]@{ Name = 'Service'; Protocol = 'UDP' }
                })
                (New-Rule @{ name = 'Program'; class = 'residual'; templateKey = 't-program'
                    program = 'C:\Gone\app.exe'
                    fields  = [ordered]@{ Name = 'Program'; Protocol = 'ICMP' }
                })
                (New-Rule @{ name = 'Family'; class = 'capability'; templateKey = 't-family'
                    packageFamilyName = 'Gone.App_abcdefghijklm'
                    fields            = [ordered]@{ Name = 'Family'; Protocol = '1' }
                })
                (New-Rule @{ name = 'Unknown'; class = 'capability'; templateKey = 't-unknown'
                    packageFamilyName = 'example-unknown-origin'
                    fields            = [ordered]@{ Name = 'Unknown'; Protocol = '2' }
                })
                (New-Rule @{ name = 'Group'; class = 'capability'; templateKey = 't-group'
                    packageFamilyName = 'Contoso.App_abcdefghijklm'
                    group             = '@{Contoso.App_1.0.0.0_x64__abcdefghijklm?ms-resource://x}'
                    fields            = [ordered]@{ Name = 'Group'; Protocol = '3' }
                })
                (New-Rule @{ name = 'Package'; class = 'guid-package'; templateKey = 't-package'
                    groupPackageName = 'Gone.App'
                    fields           = [ordered]@{ Name = 'Package'; Protocol = '4' }
                })
                (New-Rule @{ name = 'Version'; class = 'guid-package'; templateKey = 't-version'
                    groupPackageName = 'Contoso.App'
                    group            = '@{Contoso.App_1.0.0.0_x64__abcdefghijklm?ms-resource://x}'
                    fields           = [ordered]@{ Name = 'Version'; Protocol = '5' }
                })
                (New-Rule @{ name = 'Owner'; class = 'capability'; templateKey = 't-owner'
                    packageFamilyName = 'Contoso.App_abcdefghijklm'
                    ownerKind         = 'user'; owner = 'S-1-5-21-1-2-3-1001'
                    fields            = [ordered]@{ Name = 'Owner'; Protocol = '6' }
                })
                (New-Rule @{ name  = 'HNS Container Networking - {11111111-2222-3333-4444-555555555555}'
                    class = 'hns'; templateKey = 't-interface'
                    interfaceAlias = 'vEthernet (Gone)'
                    fields         = [ordered]@{ Name = 'Interface'; Protocol = '7' }
                })
                (New-Rule @{ name  = 'HNS Container Networking - {22222222-3333-4444-5555-666666666666}'
                    class = 'hns'; templateKey = 't-hns'
                    interfaceAlias = 'OtherInterface'
                    fields         = [ordered]@{ Name = 'Hns'; Protocol = '8' }
                })
            )
            $packages = @(@{ name = 'Contoso.App'; familyName = 'Contoso.App_abcdefghijklm'
                    fullName = 'x'; version = '2.0.0.0'
                })
            $snapshot = New-Snapshot $rules $packages
            $snapshot.services = @('OtherService')
            $snapshot.interfaces = @('OtherInterface')
            $snapshot.hnsNetworks = @('11111111-2222-3333-4444-555555555555')
            $programExists = { param($Path) $Path -ne 'C:\Gone\app.exe' }
            $items = @(Get-NRGarbage -Snapshot $snapshot `
                    -ProgramExists $programExists -OwnerExists $script:missing)
            @($items.Signal | Sort-Object -Unique) | Should-BeCollection @(
                'exact-duplicate', 'group-version-mismatch', 'hns-network-missing',
                'interface-missing', 'owner-missing', 'package-family-missing',
                'package-family-unknown-origin', 'package-missing',
                'package-version-old', 'program-missing', 'service-missing',
                'superseded-version')
            $accepted = @($items | ForEach-Object {
                    Get-NRAcceptedIdentity $_.Declaration.templateKey $_.Declaration.signal
                })
            @(Get-NRGarbage -Snapshot $snapshot -AcceptedKey $accepted `
                    -ProgramExists $programExists -OwnerExists $script:missing).Count |
                Should-Be 0
            $serviceOnly = @($items | Where-Object Signal -EQ 'service-missing' |
                    ForEach-Object {
                        Get-NRAcceptedIdentity $_.Declaration.templateKey $_.Declaration.signal
                    })
            $remaining = @(Get-NRGarbage -Snapshot $snapshot -AcceptedKey $serviceOnly `
                    -ProgramExists $programExists -OwnerExists $script:missing)
            $remaining.Count | Should-Be ($items.Count - 1)
            @($remaining.Signal) | Should-NotContainCollection 'service-missing'
        }
    }
    Describe 'Get-NRGarbage existence inventories' {
        It 'flags missing HNS network and inbox service from the snapshot' {
            $hns = New-Rule @{ name = 'HNS Container Networking - DNS - {11111111-2222-3333-4444-555555555555} - 0'
                class = 'hns'; templateKey = 't1'; interfaceAlias = 'vEthernet (WSL)'
                fields              = [ordered]@{ Name = 'hns'; Protocol = 'UDP' }
            }
            $inbox = New-Rule @{ name = 'Inbox1'; class = 'inbox'; templateKey = 't2'
                service = 'GoneService'
                fields  = [ordered]@{ Name = 'Inbox1'; Protocol = 'TCP' }
            }
            $snapshot = New-Snapshot @($hns, $inbox)
            $snapshot.interfaces = @('vEthernet (WSL)')
            $snapshot.services = @('OtherService')
            $snapshot.hnsNetworks = @('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee')
            $items = @(Get-NRGarbage -Snapshot $snapshot `
                    -ProgramExists $script:exists -OwnerExists $script:exists)
            @($items.Signal | Sort-Object) |
                Should-BeCollection @('hns-network-missing', 'service-missing')
            @($items | Where-Object Signal -EQ 'service-missing')[0].Command |
                Should-Be ''
            @($items | Where-Object Signal -EQ 'hns-network-missing')[0].Confidence |
                Should-Be 'medium'
            @($items | Where-Object Signal -EQ 'service-missing')[0].Confidence |
                Should-Be 'low'
            @($items | Where-Object Signal -EQ 'service-missing')[0].Reason |
                Should-Be "Service 'GoneService' does not exist"
        }
        It 'fills inventories from the snapshot and lets explicit lists override them' {
            $hns = New-Rule @{ name = 'HNS Container Networking - DNS - {11111111-2222-3333-4444-555555555555} - 0'
                class = 'hns'; templateKey = 't1'; interfaceAlias = 'vEthernet (WSL)'
                fields              = [ordered]@{ Name = 'hns'; Protocol = 'UDP' }
            }
            $inbox = New-Rule @{ name = 'Inbox1'; class = 'inbox'; templateKey = 't2'
                service = 'Svc'; fields = [ordered]@{ Name = 'Inbox1'; Protocol = 'TCP' }
            }
            $snapshot = New-Snapshot @($hns, $inbox)
            $snapshot.interfaces = @('OtherInterface')
            $snapshot.services = @('Svc')
            $snapshot.hnsNetworks = @('11111111-2222-3333-4444-555555555555')
            @((Get-NRGarbage -Snapshot $snapshot `
                        -ProgramExists $script:exists -OwnerExists $script:exists).Signal) |
                Should-BeCollection @('interface-missing')
            $items = @(Get-NRGarbage -Snapshot $snapshot `
                    -ProgramExists $script:exists -OwnerExists $script:exists `
                    -InterfaceAlias @('vEthernet (WSL)') -Service @('OtherService') `
                    -HnsNetwork @('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'))
            @($items.Signal | Sort-Object) |
                Should-BeCollection @('hns-network-missing', 'service-missing')
        }
        It 'stays silent when inventories are unknown or contain the names' {
            $hns = New-Rule @{ name = 'HNS Container Networking - DNS - {11111111-2222-3333-4444-555555555555} - 0'
                class = 'hns'; templateKey = 't1'
                fields              = [ordered]@{ Name = 'hns'; Protocol = 'UDP' }
            }
            $inbox = New-Rule @{ name = 'Inbox1'; class = 'inbox'; templateKey = 't2'
                service = 'Svc'; fields = [ordered]@{ Name = 'Inbox1'; Protocol = 'TCP' }
            }
            @(Get-NRGarbage -Snapshot (New-Snapshot @($hns, $inbox)) `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
            $snapshot = New-Snapshot @($hns, $inbox)
            $snapshot.services = @('Svc')
            $snapshot.hnsNetworks = @('11111111-2222-3333-4444-555555555555')
            @(Get-NRGarbage -Snapshot $snapshot `
                    -ProgramExists $script:exists -OwnerExists $script:exists).Count |
                Should-Be 0
        }
    }
}
