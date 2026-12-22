Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"
        . "$PSScriptRoot/Common/PSNetRules.InventoryShape.ps1"

        function New-RawRule {
            param([hashtable] $Override = @{})
            $raw = @{
                name = 'Inbox-Rule'; displayName = 'Inbox'; group = '@FirewallAPI.dll,-1'
                enabled = $true; direction = 'Inbound'; action = 'Allow'
                profile = @('Any'); owner = ''; packageFamilyName = ''; program = '%SystemRoot%\system32\svchost.exe'
                package = ''; protocol = 'TCP'; localPort = @('3389'); remotePort = @('Any')
                remoteAddress = @('Any'); interfaceAlias = @('Any'); service = 'TermService'
                fields = [ordered]@{ Enabled = 'True'; Protocol = 'TCP' }
            }
            foreach ($key in $Override.Keys) { $raw[$key] = $Override[$key] }
            $raw
        }
        function New-Inventory {
            param([array] $Rules, [array] $Defaults)
            @{
                capturedAt = '2026-12-19T12:00:00+09:00'; osBuild = '26100'
                rules = $Rules; systemDefaults = $Defaults
                profiles = @(); activeProfiles = @(@{ name = 'Public' })
                nrpt = @(); dynamicKeywords = @(); packages = @()
                appContainerMappings = @(@{ moniker = 'Contoso.App_abc'; displayName = 'App' })
                appContainerUser     = 'PC\user'
                externalRules = @(); interfaces = @(); services = @(); hnsNetworks = @()
            }
        }
        $script:policies = Merge-NRPolicy -UserPolicy @{ classDefinitions = @(); dispositionOverrides = @() } -DefaultPolicy (Get-NRDefaultPolicy)
    }

    Describe 'Get-NRHash and group package name derivation' {
        It 'hashes deterministically' {
            Get-NRHash -Text 'abc' | Should-Be (Get-NRHash -Text 'abc')
            Get-NRHash -Text 'abc' | Should-NotBe (Get-NRHash -Text 'abd')
            (Get-NRHash -Text '').Length | Should-Be 64
        }
        It 'derives the package name from the resource group for any rule' {
            (ConvertTo-NRRuleRecord -InSystemDefaults $false -Raw (New-RawRule @{
                    name  = '{11111111-1111-1111-1111-111111111111}'
                    group = '@{Contoso.App_1.0.0.0_x64__abc?ms-resource://x}'
                })).groupPackageName | Should-Be 'Contoso.App'
            (ConvertTo-NRRuleRecord -InSystemDefaults $false -Raw (New-RawRule @{
                    name  = 'Contoso.App_abc-Out-Allow-AllCapabilities'
                    group = '@{Contoso.App_1.0.0.0_x64__abc?ms-resource://x}'
                })).groupPackageName | Should-Be 'Contoso.App'
            (ConvertTo-NRRuleRecord -Raw (New-RawRule) -InSystemDefaults $true).groupPackageName |
                Should-Be ''
        }
        It 'records both package names without classifying at capture' {
            # Name prefix may carry the owner SID; PackageFamilyName is the
            # property as-is, and the Group package name is kept beside it.
            $user = 'S-1-5-21-3060133473-1990824124-3245160750-1001'
            $record = ConvertTo-NRRuleRecord -InSystemDefaults $false -Raw (New-RawRule @{
                    name              = "Microsoft.WindowsCalculator_8wekyb3d8bbwe$user-Out-Allow-AllCapabilities"
                    owner             = $user
                    group             = '@{Contoso.App_1.0.0.0_x64__abc?ms-resource://x}'
                    packageFamilyName = 'Microsoft.WindowsCalculator_8wekyb3d8bbwe'
                })
            $record.packageFamilyName |
                Should-Be 'Microsoft.WindowsCalculator_8wekyb3d8bbwe'
            $record.groupPackageName | Should-Be 'Contoso.App'
            $record.hasPackageFamilyName | Should-BeTrue
            $record.hasGroupPackageName | Should-BeTrue
            $empty = ConvertTo-NRRuleRecord -InSystemDefaults $false -Raw (New-RawRule @{
                    name              = 'Contoso.App_abc-Out-Allow-AllCapabilities'
                    packageFamilyName = $null
                })
            $empty.packageFamilyName | Should-Be ''
            $empty.hasPackageFamilyName | Should-BeFalse
            $empty.hasGroupPackageName | Should-BeFalse
        }
    }

    Describe 'ConvertTo-NRRuleRecord' {
        It 'normalizes a raw rule; class waits for policy evaluation' {
            $record = ConvertTo-NRRuleRecord -Raw (New-RawRule) -InSystemDefaults $true
            $record.class | Should-BeNull
            $record.templateKey | Should-BeNull
            $record.hasPackageFamilyName | Should-BeFalse
            $record.fieldsHash.Length | Should-Be 64
            $withFamily = ConvertTo-NRRuleRecord -InSystemDefaults $false -Raw (New-RawRule @{
                    packageFamilyName = 'Contoso.App_abcdefghijklm'
                })
            $withFamily.hasPackageFamilyName | Should-BeTrue
        }
    }

    Describe 'Get-NRDeviation' {
        It 'compares Enabled in quick mode and fields in full mode' {
            $rule = ConvertTo-NRRuleRecord -Raw (New-RawRule @{
                    fields = [ordered]@{ Enabled = 'True'; Protocol = 'UDP' }
                }) -InSystemDefaults $true
            $baseline = ConvertTo-NRRuleRecord -Raw (New-RawRule @{
                    enabled = $false
                    fields  = [ordered]@{ Enabled = 'False'; Protocol = 'TCP' }
                }) -InSystemDefaults $true
            $quick = Get-NRDeviation -Rule $rule -Baseline $baseline -Full $false
            $quick.EnabledDiffers | Should-BeTrue
            $quick.BaselineEnabled | Should-BeFalse
            $quick.ChangedFields.Count | Should-Be 0
            $full = Get-NRDeviation -Rule $rule -Baseline $baseline -Full $true
            $full.ChangedFields | Should-BeCollection @('Enabled', 'Protocol')
        }
        It 'ignores store metadata that always differs between stores' {
            # PolicyStoreSource/Type describe the store enumerated from, not
            # the rule. A rule differing only in store metadata has no
            # deviation; a real field difference beside it still reports.
            $rule = ConvertTo-NRRuleRecord -Raw (New-RawRule @{
                    fields = [ordered]@{
                        Enabled = 'True'; Protocol = 'TCP'
                        PolicyStore           = 'PersistentStore'
                        PolicyStoreSource     = 'Local'
                        PolicyStoreSourceType = 'Local'
                        InstanceID = 'Inbox-Rule'; Status = 'OK'
                    }
                }) -InSystemDefaults $true
            $baseline = ConvertTo-NRRuleRecord -Raw (New-RawRule @{
                    fields = [ordered]@{
                        Enabled = 'True'; Protocol = 'TCP'
                        PolicyStore           = 'SystemDefaults'
                        PolicyStoreSource     = 'SystemDefaults'
                        PolicyStoreSourceType = 'SystemDefaults'
                        InstanceID = 'Inbox-Rule'; Status = 'OK'
                    }
                }) -InSystemDefaults $true
            $deviation = Get-NRDeviation -Rule $rule -Baseline $baseline -Full $true
            $deviation.ChangedFields.Count | Should-Be 0
            $deviation.EnabledDiffers | Should-BeFalse
        }
    }

    Describe 'Test-NRFullCheckDue' {
        BeforeAll {
            $script:summary = [pscustomobject]@{
                LastFullCheck = '2026-12-01T12:00:00+09:00'; LastOsBuild = '26100'
                LastPolicyHash = 'p1'; LastDeclarationHash = 'd1'
            }
            $script:now = [DateTimeOffset]::Parse('2026-12-19T12:00:00+09:00')
        }
        It 'is not due when nothing changed' {
            $result = Test-NRFullCheckDue -Summary $script:summary -OsBuild '26100' `
                -PolicyHash 'p1' -DeclarationHash 'd1' -Now $script:now
            $result.Due | Should-BeFalse
            $result.Reasons.Count | Should-Be 0
        }
        It 'is due for each OR condition' {
            (Test-NRFullCheckDue -Summary $null -OsBuild '26100' -PolicyHash 'p1' `
                -DeclarationHash 'd1' -Now $script:now).Reasons |
                Should-ContainCollection 'no-previous-full-check'
            (Test-NRFullCheckDue -Summary $script:summary -OsBuild '26100' -PolicyHash 'p1' `
                -DeclarationHash 'd1' -Now $script:now -Manual $true).Reasons |
                Should-ContainCollection 'manual'
            (Test-NRFullCheckDue -Summary $script:summary -OsBuild '26100' -PolicyHash 'p1' `
                -DeclarationHash 'd1' -Now $script:now -UndeclaredEnabledDeviation $true).Reasons |
                Should-ContainCollection 'undeclared-enabled-deviation'
            (Test-NRFullCheckDue -Summary $script:summary -OsBuild '26200' -PolicyHash 'p2' `
                -DeclarationHash 'd2' -Now $script:now.AddDays(30)).Reasons |
                Should-BeCollection @('interval-elapsed', 'os-build-changed', 'policy-changed', 'declarations-changed')
        }
    }

    Describe 'Get-NRSnapshot and Invoke-NRCapture' {
        BeforeAll {
            $script:inventory = New-Inventory -Rules @(
                New-RawRule
                New-RawRule @{
                    name = 'Contoso.App_abc-Out-Allow-AllCapabilities'; direction = 'Outbound'
                    packageFamilyName = 'Contoso.App_abc'
                    program = 'Any'; localPort = @('Any')
                }
                New-RawRule @{
                    name = '{22222222-2222-2222-2222-222222222222}'; program = 'Any'
                    localPort = @('32683')
                }
            ) -Defaults @(
                New-RawRule @{ enabled = $false; fields = [ordered]@{ Enabled = 'False'; Protocol = 'TCP' } }
            )
        }
        It 'builds a classified snapshot with deviations' {
            $snapshot = Get-NRSnapshot -Inventory $script:inventory -Policy $script:policies -FullCheck $true
            $snapshot.classCounts['inbox'] | Should-Be 1
            $snapshot.classCounts['capability'] | Should-Be 1
            $snapshot.classCounts['residual'] | Should-Be 1
            @($snapshot.summaryClasses) | Should-BeCollection @('capability')
            $snapshot.activeProfiles[0].name | Should-Be 'Public'
            $snapshot.appContainerMappings[0].moniker | Should-Be 'Contoso.App_abc'
            $snapshot.appContainerUser | Should-Be 'PC\user'
            $inbox = $snapshot.rules | Where-Object { $_.class -eq 'inbox' }
            $inbox.disposition | Should-Be 'deviation'
            $inbox.deviation.EnabledDiffers | Should-BeTrue
            $capability = $snapshot.rules | Where-Object { $_.class -eq 'capability' }
            $capability.disposition | Should-Be 'ignore'
            (Test-NRPackageFamilyShape -Record @($snapshot.rules)).Count | Should-Be 0
            $capability.deviation | Should-BeNull
            $snapshot.baselineHash.Length | Should-Be 64
            $snapshot.previousExternalKeys | Should-BeNull
            $snapshot.previousClassCounts | Should-BeNull
            $snapshot.previousBaselineHash | Should-BeNull
            $withoutActive = $script:inventory.Clone()
            $withoutActive.activeProfiles = @(); $withoutActive.appContainerMappings = @()
            $bare = Get-NRSnapshot -Inventory $withoutActive -Policy $script:policies -FullCheck $false
            $bare.activeProfiles.Count | Should-Be 0
            $bare.appContainerMappings.Count | Should-Be 0
        }
        It 'records a missing baseline rule as a deviation, without crashing' {
            # Baseline is defined (inherited from the inbox class definition)
            # but SystemDefaults has no same-name rule: report, not throw.
            $policy = Merge-NRPolicy -DefaultPolicy (Get-NRDefaultPolicy) -UserPolicy @{
                classDefinitions = @(); dispositionOverrides = @(
                    @{ id = 'bad'; match = @{ nameRegex = 'No-Baseline' }
                        disposition = 'deviation'; baseline = $null
                    })
            }
            $inventory = New-Inventory -Rules @(
                New-RawRule @{ name = 'No-Baseline-Rule' }) -Defaults @()
            $snapshot = Get-NRSnapshot -Inventory $inventory -Policy $policy -FullCheck $true
            $snapshot.rules[0].disposition | Should-Be 'deviation'
            $snapshot.rules[0].deviation.BaselineEnabled | Should-BeNull
            $snapshot.rules[0].deviation.EnabledDiffers | Should-BeFalse
            $snapshot.rules[0].deviation.ChangedFields.Count | Should-Be 0
        }
        It 'writes snapshot and appends a record, escalating to full check' {
            $dir = Join-Path $TestDrive 'config'
            New-Item -ItemType Directory -Path $dir | Out-Null
            $paths = Get-NRConfigPath -ConfigDir $dir
            $result = Invoke-NRCapture -Inventory $script:inventory -Policy $script:policies `
                -ConfigPath $paths -DeclarationHash 'd1'
            $result.FullCheck.Due | Should-BeTrue
            $result.FullCheck.Reasons | Should-ContainCollection 'undeclared-enabled-deviation'
            $result.Snapshot.fullCheck | Should-BeTrue
            Test-Path $paths.Snapshot | Should-BeTrue
            $records = @(Get-Content $paths.Records)
            $records.Count | Should-Be 1
            ($records[0] | ConvertFrom-Json).templates.Count | Should-Be 3
            $second = Invoke-NRCapture -Inventory $script:inventory -Policy $script:policies `
                -ConfigPath $paths -DeclarationHash 'd1' `
                -DeclaredDeviation @([pscustomobject]@{ name = 'Inbox-Rule'; enabled = $true })
            $second.FullCheck.Due | Should-BeFalse
            @(Get-Content $paths.Records).Count | Should-Be 2
        }
        It 'honours -WhatIf' {
            $dir = Join-Path $TestDrive 'whatif'
            New-Item -ItemType Directory -Path $dir | Out-Null
            $paths = Get-NRConfigPath -ConfigDir $dir
            $null = Invoke-NRCapture -Inventory $script:inventory -Policy $script:policies `
                -ConfigPath $paths -WhatIf
            Test-Path $paths.Snapshot | Should-BeFalse
        }
    }

    Describe 'Mutant-hardening assertions' {
        It 'joins multi-value fields and stamps schema version' {
            $record = ConvertTo-NRRuleRecord -Raw (New-RawRule @{
                    localPort = @('80', '443'); remotePort = @('53', '853')
                    remoteAddress = @('Any', 'LocalSubnet'); interfaceAlias = @('Wi-Fi', 'Ethernet')
                }) -InSystemDefaults $true
            $record.localPort | Should-Be '80,443'
            $record.remotePort | Should-Be '53,853'
            $record.remoteAddress | Should-Be 'Any,LocalSubnet'
            $record.interfaceAlias | Should-Be 'Wi-Fi,Ethernet'
            $inventory = New-Inventory -Rules @(New-RawRule) -Defaults @(New-RawRule)
            $snapshot = Get-NRSnapshot -Inventory $inventory -Policy $script:policies -FullCheck $true
            $snapshot.schemaVersion | Should-Be 1
            $snapshot.classCounts['inbox'] | Should-Be 1
            $inbox = $snapshot.rules[0]
            $inbox.deviation.ChangedFields.Count | Should-Be 0
            $expectedBaseline = Get-NRHash -Text "Inbox-Rule=$($inbox.fieldsHash)"
            $snapshot.baselineHash | Should-Be $expectedBaseline
        }
        It 'counts duplicate templates and same-class rules' {
            $inventory = New-Inventory -Rules @(
                New-RawRule
                New-RawRule @{ name = 'Inbox-Rule-2' }
            ) -Defaults @(
                New-RawRule
                New-RawRule @{ name = 'Inbox-Rule-2' }
            )
            $dir = Join-Path $TestDrive 'dup'
            New-Item -ItemType Directory -Path $dir | Out-Null
            $paths = Get-NRConfigPath -ConfigDir $dir
            $result = Invoke-NRCapture -Inventory $inventory -Policy $script:policies `
                -ConfigPath $paths -DeclarationHash 'd1'
            $result.Snapshot.classCounts['inbox'] | Should-Be 2
            $record = Get-Content $paths.Records | Select-Object -First 1 | ConvertFrom-Json
            $record.templates.Count | Should-Be 2
            @($record.templates | Where-Object { $_.count -eq 1 }).Count | Should-Be 2
            $record.templates[0].class | Should-Be 'inbox'
            $saved = Get-Content $paths.Snapshot -Raw | ConvertFrom-Json
            $saved.rules[0].deviation.ChangedFields.Count | Should-Be 0
            $saved.policyHash.Length | Should-Be 64
            $second = Invoke-NRCapture -Inventory $inventory -Policy $script:policies `
                -ConfigPath $paths -DeclarationHash 'd1'
            $second.FullCheck.Due | Should-BeFalse
            $second.Snapshot.fullCheck | Should-BeFalse
        }
        It 'is due exactly at the interval boundary' {
            $summary = [pscustomobject]@{
                LastFullCheck = '2026-11-19T12:00:00+09:00'; LastOsBuild = '26100'
                LastPolicyHash = 'p1'; LastDeclarationHash = 'd1'
            }
            $now = [DateTimeOffset]::Parse('2026-12-19T12:00:00+09:00')
            $result = Test-NRFullCheckDue -Summary $summary -OsBuild '26100' `
                -PolicyHash 'p1' -DeclarationHash 'd1' -Now $now
            $result.Due | Should-BeTrue
            $result.Reasons | Should-BeCollection @('interval-elapsed')
        }
    }

    Describe 'Template summary duplicates and JSON depth' {
        It 'groups identical templates into one record entry' {
            $inventory = New-Inventory -Rules @(
                New-RawRule @{
                    name = '{11111111-1111-1111-1111-111111111111}'
                    program = 'C:\App\1.0.0.0\app.exe'; localPort = @('Any')
                }
                New-RawRule @{
                    name = '{22222222-2222-2222-2222-222222222222}'
                    program = 'C:\App\2.0.0.0\app.exe'; localPort = @('Any')
                }
            ) -Defaults @()
            $dir = Join-Path $TestDrive 'tmpl'
            New-Item -ItemType Directory -Path $dir | Out-Null
            $paths = Get-NRConfigPath -ConfigDir $dir
            $result = Invoke-NRCapture -Inventory $inventory -Policy $script:policies `
                -ConfigPath $paths -DeclarationHash 'd1'
            $record = Get-Content $paths.Records | Select-Object -First 1 | ConvertFrom-Json
            $record.templates.Count | Should-Be 1
            $record.templates[0].count | Should-Be 2
            $record.templates[0].class | Should-Be 'guid-program'
            $expectedPolicyHash = Get-NRHash -Text ($script:policies | ConvertTo-Json -Compress -Depth 8)
            $result.Snapshot.policyHash | Should-Be $expectedPolicyHash
            $saved = Get-Content $paths.Snapshot -Raw | ConvertFrom-Json
            $saved.rules[0].fields.Enabled | Should-Be 'True'
            $saved.rules[0].templateKey | Should-MatchString 'guid-program'
        }
    }

    Describe 'external rules in snapshot' {
        It 'carries external rules through' {
            $inventory = New-Inventory -Rules @((New-RawRule)) -Defaults @((New-RawRule))
            $inventory.externalRules = @(@{ name = 'Gpo'; displayName = 'GPO'
                    group = ''; direction = 'Inbound'
                    action = 'Allow'; enabled = $true; source = 'GroupPolicy'
                })
            $snapshot = Get-NRSnapshot -Inventory $inventory -Policy $script:policies `
                -FullCheck $false
            $snapshot.externalRules.Count | Should-Be 1
            $snapshot.externalRules[0].name | Should-Be 'Gpo'
        }
        It 'records external rule keys on capture' {
            $inventory = New-Inventory -Rules @((New-RawRule)) -Defaults @((New-RawRule))
            $inventory.externalRules = @(@{ name = '{GUID}'; displayName = 'GPO'
                    group = ''; direction = 'Inbound'
                    action = 'Allow'; enabled = $true; source = 'GroupPolicy'
                })
            $dir = Join-Path $TestDrive 'external'
            New-Item -ItemType Directory -Path $dir | Out-Null
            $paths = Get-NRConfigPath -ConfigDir $dir
            $null = Invoke-NRCapture -Inventory $inventory -Policy $script:policies `
                -ConfigPath $paths -DeclarationHash 'd1'
            $record = Get-Content $paths.Records | Select-Object -First 1 |
                ConvertFrom-Json
            @($record.externalKeys) | Should-BeCollection @('GroupPolicy||GPO|Inbound')
        }
    }

    Describe 'snapshot existence inventories' {
        It 'carries interfaces, services, and HNS networks into the snapshot' {
            $inventory = New-Inventory @(New-RawRule) @(New-RawRule)
            $inventory.interfaces = @('Wi-Fi')
            $inventory.services = @('Svc')
            $inventory.hnsNetworks = @('11111111-2222-3333-4444-555555555555')
            $snapshot = Get-NRSnapshot -Inventory $inventory -Policy $script:policies -FullCheck $false
            $snapshot.interfaces | Should-BeCollection @('Wi-Fi')
            $snapshot.services | Should-BeCollection @('Svc')
            $snapshot.hnsNetworks.Count | Should-Be 1
        }
    }
}
