Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"
        $script:defaults = Get-NRDefaultPolicy
        function New-Set {
            param([array] $Classes = @(), [array] $Overrides = @())
            @{ classDefinitions = @($Classes); dispositionOverrides = @($Overrides) }
        }
    }

    Describe 'Get-NRDefaultPolicy' {
        It 'loads the bundled defaults in order' {
            @($script:defaults.classDefinitions | ForEach-Object { $_.id }) |
                Should-BeCollection @('inbox', 'capability', 'guid-package',
                    'guid-program', 'hns', 'residual')
            @($script:defaults.classDefinitions | ForEach-Object { $_.class }) |
                Should-BeCollection @('inbox', 'capability', 'guid-package',
                    'guid-program', 'hns', 'residual')
            $script:defaults.classDefinitions[-1].match.Count | Should-Be 0
            $script:defaults.classDefinitions[1].identity['target'] |
                Should-Be 'packageFamilyName'
            $script:defaults.classDefinitions[2].identity['target'] |
                Should-Be 'groupPackageName'
            $script:defaults.classDefinitions[0].garbage['deletion'] |
                Should-Be 'reportOnly'
            $script:defaults.classDefinitions[1].summary['countDelta'] |
                Should-BeTrue
            $script:defaults.dispositionOverrides.Count | Should-Be 0
            $script:defaults.classDefinitions[0].disposition | Should-Be 'deviation'
            $script:defaults.classDefinitions[0].baseline | Should-Be 'systemDefaults'
            $script:defaults.classDefinitions[1].disposition | Should-Be 'ignore'
            $script:defaults.classDefinitions[1].baseline | Should-BeNull
            @($script:defaults.classDefinitions[1].anomalies | ForEach-Object { $_.name }) |
                Should-BeCollection @('absolute-program', 'block-action',
                    'specific-port', 'unexpected-owner')
        }
        It 'validates cleanly' {
            @(Test-NRPolicySet -Policy $script:defaults -DefaultPolicy $script:defaults).Count |
                Should-Be 0
        }
    }

    Describe 'Merge-NRPolicy' {
        It 'puts user items before defaults in each list' {
            $user = New-Set -Classes @(@{ id = 'mine-class'; class = 'mine'
                    match = @{}; disposition = 'report'; baseline = $null
                }) `
                -Overrides @(@{ id = 'mine'; match = @{}; disposition = 'report'
                    baseline = $null
                })
            $merged = Merge-NRPolicy -UserPolicy $user -DefaultPolicy $script:defaults
            @($merged.classDefinitions | ForEach-Object { $_.id }) |
                Should-BeCollection @('mine-class', 'inbox', 'capability',
                    'guid-package', 'guid-program', 'hns', 'residual')
            @($merged.dispositionOverrides | ForEach-Object { $_.id }) |
                Should-BeCollection @('mine')
        }
        It 'replaces a default class definition with the same id' {
            $user = New-Set -Classes @(@{ id = 'capability'; class = 'capability'
                    match = @{}; disposition = 'report'; baseline = $null
                })
            $merged = Merge-NRPolicy -UserPolicy $user -DefaultPolicy $script:defaults
            @($merged.classDefinitions | ForEach-Object { $_.id }) |
                Should-BeCollection @('capability', 'inbox', 'guid-package',
                    'guid-program', 'hns', 'residual')
            $merged.classDefinitions[0].disposition | Should-Be 'report'
        }
        It 'drops disabled defaults' {
            $merged = Merge-NRPolicy -UserPolicy (New-Set) `
                -DefaultPolicy $script:defaults -DisabledDefaultId @('hns', 'capability')
            @($merged.classDefinitions | ForEach-Object { $_.id }) |
                Should-BeCollection @('inbox', 'guid-package', 'guid-program', 'residual')
        }
    }

    Describe 'Read-NRPolicyFile' {
        It 'reads user policies and disabled ids' {
            $path = Join-Path $TestDrive 'policies.json'
            @{
                disabledDefaultIds   = @('hns')
                classDefinitions     = @(
                    @{ id = 'mine'; class = 'mine-class'; disposition = 'ignore'
                        match     = @{ direction = 'Inbound'; not = @{ action = 'Block' } }
                        anomalies = @(@{ name = 'odd'; match = @{ enabled = $false } })
                    }
                )
                dispositionOverrides = @(
                    @{ id = 'mine-override'; disposition = 'report'
                        match = @{ direction = 'Outbound' }
                    }
                )
                policies             = @()
            } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path
            $result = Read-NRPolicyFile -Path $path
            $result.disabledDefaultIds | Should-BeCollection @('hns')
            $result.unknownKeys | Should-BeCollection @('policies')
            $result.classDefinitions.Count | Should-Be 1
            $result.classDefinitions[0].id | Should-Be 'mine'
            $result.classDefinitions[0].match['direction'] | Should-Be 'Inbound'
            $result.classDefinitions[0].match['not']['action'] | Should-Be 'Block'
            $result.classDefinitions[0].class | Should-Be 'mine-class'
            $result.classDefinitions[0].anomalies[0].name | Should-Be 'odd'
            $result.classDefinitions[0].anomalies[0].match['enabled'] | Should-BeFalse
            $result.classDefinitions[0].baseline | Should-BeNull
            $result.dispositionOverrides[0].id | Should-Be 'mine-override'
        }
        It 'reads a file with only one list and flags override class keys' {
            $path = Join-Path $TestDrive 'override-only.json'
            @{ dispositionOverrides = @(
                    @{ id = 'o'; disposition = 'report'; match = @{}
                        class = 'nope'; anomalies = @()
                    } )
            } |
                ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path
            $result = Read-NRPolicyFile -Path $path
            $result.classDefinitions.Count | Should-Be 0
            @($result.disabledDefaultIds).Count | Should-Be 0
            @($result.dispositionOverrides[0].presentKeys | Sort-Object) |
                Should-BeCollection @('anomalies', 'class', 'disposition', 'id', 'match')
        }
        It 'reads a missing optional file as empty and throws otherwise' {
            $path = Join-Path $TestDrive 'absent-policies.json'
            $result = Read-NRPolicyFile -Path $path -Optional
            $result.classDefinitions.Count | Should-Be 0
            $result.dispositionOverrides.Count | Should-Be 0
            @($result.disabledDefaultIds).Count | Should-Be 0
            @($result.unknownKeys).Count | Should-Be 0
            { Read-NRPolicyFile -Path $path } | Should-Throw
        }
    }

    Describe 'Test-NRPolicySet' {
        It 'reports duplicate ids across both lists' {
            $policy = New-Set -Classes @(
                @{ id = 'a'; class = 'a-class'; match = @{}; disposition = 'ignore'; baseline = $null }
            ) -Overrides @(
                @{ id = 'a'; match = @{}; disposition = 'report'; baseline = $null }
            )
            Test-NRPolicySet -Policy $policy | Should-BeCollection @("duplicate policy id 'a'")
        }
        It 'reports missing required keys as validation errors, not exceptions' {
            $path = Join-Path $TestDrive 'missing-keys.json'
            '{"classDefinitions":[{"id":"a","anomalies":[{}]}],"dispositionOverrides":[{}]}' |
                Set-Content -LiteralPath $path
            $parsed = Read-NRPolicyFile -Path $path
            $policy = @{ classDefinitions = @($parsed.classDefinitions)
                dispositionOverrides      = @($parsed.dispositionOverrides)
            }
            $errors = @(Test-NRPolicySet -Policy $policy)
            $errors | Should-ContainCollection "class definition 'a': missing required key 'class'"
            $errors | Should-ContainCollection "class definition 'a': missing required key 'match'"
            $errors | Should-ContainCollection "class definition 'a': missing required key 'disposition'"
            $errors | Should-ContainCollection "class definition 'a' anomaly: missing required key 'name'"
            $errors | Should-ContainCollection "class definition 'a' anomaly: missing required key 'match'"
            $errors | Should-ContainCollection "disposition override '': missing required key 'id'"
            $errors | Should-ContainCollection "disposition override '': missing required key 'match'"
            $errors | Should-ContainCollection "disposition override '': missing required key 'disposition'"
        }
        It 'reports null items, matches, and anomalies as validation errors' {
            $path = Join-Path $TestDrive 'nulls.json'
            ('{"classDefinitions":[null,{"id":"a","class":"c","disposition":"report",' +
            '"match":null,"anomalies":[null]}],"dispositionOverrides":[]}') |
                Set-Content -LiteralPath $path
            $parsed = Read-NRPolicyFile -Path $path
            $policy = @{ classDefinitions = @($parsed.classDefinitions)
                dispositionOverrides      = @($parsed.dispositionOverrides)
            }
            $errors = @(Test-NRPolicySet -Policy $policy)
            $errors | Should-ContainCollection "class definition '': missing required key 'id'"
            $errors | Should-ContainCollection "class definition 'a' anomaly: missing required key 'name'"
            $errors | Should-ContainCollection "class definition 'a' anomaly: missing required key 'match'"
        }
        It 'reports unknown dispositions and baselines' {
            $policy = New-Set -Classes @(
                @{ id = 'a'; class = 'a-class'; match = @{}; disposition = 'shrug'; baseline = $null }
                @{ id = 'b'; class = 'b-class'; match = @{ inSystemDefaults = $true }
                    disposition = 'deviation'; baseline = 'moon'
                }
            )
            Test-NRPolicySet -Policy $policy | Should-BeCollection @(
                "class definition 'a': unknown disposition 'shrug'"
                "class definition 'b': unsupported baseline 'moon'"
            )
        }
        It 'requires a baseline for deviation in both lists' {
            # Override b has no baseline and no class definition to inherit
            # one from; override f carries its own baseline.
            $policy = New-Set -Classes @(
                @{ id = 'a'; class = 'a-class'; match = @{ inSystemDefaults = $true }
                    disposition = 'deviation'; baseline = $null
                }
            ) -Overrides @(
                @{ id = 'b'; match = @{ inSystemDefaults = $true }
                    disposition = 'deviation'; baseline = $null
                }
                @{ id = 'c'; match = @{}; disposition = 'report'; baseline = 'moon' }
                @{ id = 'd'; match = @{}; disposition = 'report'; baseline = $null }
                @{ id = 'f'; match = @{ inSystemDefaults = $true }
                    disposition = 'deviation'; baseline = 'systemDefaults'
                }
            )
            Test-NRPolicySet -Policy $policy | Should-BeCollection @(
                "class definition 'a': unsupported baseline ''"
                "disposition override 'b': unsupported baseline ''"
                "disposition override 'c': unsupported baseline 'moon'"
                'classDefinitions must include a catch-all definition (empty match) so every rule can be classified'
            )
            $inherited = New-Set -Classes @(
                @{ id = 'a'; class = 'a-class'; match = @{ inSystemDefaults = $true }
                    disposition = 'deviation'; baseline = 'systemDefaults'
                }
                @{ id = 'residual'; class = 'residual'; match = @{}
                    disposition = 'report'; baseline = $null
                }
            ) -Overrides @(
                @{ id = 'b'; match = @{ inSystemDefaults = $true }
                    disposition = 'deviation'; baseline = $null
                }
            )
            @(Test-NRPolicySet -Policy $inherited).Count | Should-Be 0
        }
        It 'accepts deviation without inSystemDefaults when baseline is defined' {
            # No baseline rule is reported as a deviation at capture/report
            # time, not a validation error; only a missing baseline is.
            $policy = New-Set -Classes @(
                @{ id = 'a'; class = 'a-class'; match = @{}
                    disposition = 'deviation'; baseline = 'systemDefaults'
                }
            ) -Overrides @(
                @{ id = 'c'; match = @{}; disposition = 'deviation'; baseline = $null }
            )
            @(Test-NRPolicySet -Policy $policy).Count | Should-Be 0
        }
        It 'reports predicate errors with the policy id' {
            $policy = New-Set -Classes @(@{ id = 'residual'; class = 'residual'
                    match = @{}; disposition = 'report'; baseline = $null
                }) `
                -Overrides @(@{ id = 'a'; match = @{ nope = 1 }
                    disposition = 'ignore'; baseline = $null
                })
            Test-NRPolicySet -Policy $policy |
                Should-BeCollection @("disposition override 'a': unknown predicate field 'nope'")
        }
        It 'accepts disabled ids that name a default' {
            @(Test-NRPolicySet -Policy $script:defaults -DefaultPolicy $script:defaults `
                    -DisabledDefaultId @('hns')).Count | Should-Be 0
        }
        It 'reports disabled ids that name no default' {
            Test-NRPolicySet -Policy $script:defaults -DefaultPolicy $script:defaults `
                -DisabledDefaultId @('ghost') |
                Should-BeCollection @("disabledDefaultIds names unknown default policy 'ghost'")
        }
    }

    Describe 'Get-NRUnreachablePolicy' {
        It 'flags policies shadowed by an earlier subset' {
            $policy = New-Set -Overrides @(
                @{ id = 'broad'; match = @{ direction = 'Inbound' }; disposition = 'ignore'; baseline = $null }
                @{ id = 'narrow'; match = @{ direction = 'Inbound'; action = 'Allow' }; disposition = 'report'; baseline = $null }
                @{ id = 'other'; match = @{ direction = 'Outbound' }; disposition = 'report'; baseline = $null }
            )
            Get-NRUnreachablePolicy -Policy $policy | Should-BeCollection @('narrow')
        }
        It 'flags everything after a match-all policy' {
            $policy = New-Set -Overrides @(
                @{ id = 'all'; match = @{}; disposition = 'ignore'; baseline = $null }
                @{ id = 'never'; match = @{ direction = 'Inbound' }; disposition = 'report'; baseline = $null }
            )
            Get-NRUnreachablePolicy -Policy $policy | Should-BeCollection @('never')
        }
        It 'returns nothing for the defaults' {
            @(Get-NRUnreachablePolicy -Policy $script:defaults).Count | Should-Be 0
        }
    }

    Describe 'Get-NRDisposition' {
        It 'applies the defaults to representative rules' {
            $inbox = Get-NRDisposition -Policy $script:defaults -Rule @{
                name = 'RemoteDesktop-UserMode-In-TCP'; inSystemDefaults = $true; hasPackage = $false
            }
            $inbox.PolicyId | Should-Be 'inbox'
            $inbox.Disposition | Should-Be 'deviation'
            $inbox.Baseline | Should-Be 'systemDefaults'
            $inbox.Class | Should-Be 'inbox'
            $inbox.ClassPolicyId | Should-Be 'inbox'
            $inbox.Anomalies.Count | Should-Be 0

            $capability = Get-NRDisposition -Explain -Policy $script:defaults -Rule @{
                name = 'Microsoft.Foo-Out-Allow-AllCapabilities'
                inSystemDefaults = $false; hasPackage = $false
                hasPackageFamilyName = $true; program = 'Any'; action = 'Allow'
                localPort = 'Any'; owner = 'S-1-5-18'
            }
            $capability.PolicyId | Should-Be 'capability'
            $capability.Disposition | Should-Be 'ignore'
            $capability.Evaluated.Count | Should-Be 2
            $capability.Evaluated[0].Matched | Should-BeFalse
            $capability.Evaluated[1].Matched | Should-BeTrue
            @($capability.Evaluated[1].Conditions.Field) |
                Should-ContainCollection 'nameRegex'
            $capability.Class | Should-Be 'capability'
            $capability.Anomalies.Count | Should-Be 0

            $guidPackage = Get-NRDisposition -Policy $script:defaults -Rule @{
                name = '{F1E06B95-E024-48AB-9CB0-66329FABF2A1}'
                inSystemDefaults = $false; hasPackage = $true
            }
            $guidPackage.PolicyId | Should-Be 'guid-package'
            $guidPackage.Class | Should-Be 'guid-package'
            $guidPackage.Evaluated.Count | Should-Be 0

            $guidProgram = Get-NRDisposition -Policy $script:defaults -Rule @{
                name    = '{F1E06B95-E024-48AB-9CB0-66329FABF2A1}'
                inSystemDefaults = $false; hasPackage = $false
                program = 'C:\Foo\bar.exe'
            }
            $guidProgram.PolicyId | Should-Be 'guid-program'
            $guidProgram.Class | Should-Be 'guid-program'
            $guidProgram.Disposition | Should-Be 'report'

            $hns = Get-NRDisposition -Policy $script:defaults -Rule @{
                name = 'HNS Container Networking - DNS (UDP-In) - X - 0'
                inSystemDefaults = $false; hasPackage = $false
            }
            $hns.PolicyId | Should-Be 'hns'
            $hns.Class | Should-Be 'hns'
        }
        It 'needs both the capability name and PackageFamilyName' {
            $nameOnly = Get-NRDisposition -Policy $script:defaults -Rule @{
                name                 = 'Microsoft.Foo-Out-Allow-AllCapabilities'
                inSystemDefaults = $false; hasPackage = $false
                hasPackageFamilyName = $false
            }
            $nameOnly.Class | Should-Be 'residual'
            $nameOnly.Disposition | Should-Be 'report'
            $nameOnly.Anomalies.Count | Should-Be 0
            $familyOnly = Get-NRDisposition -Policy $script:defaults -Rule @{
                name = 'SomePlainName'; inSystemDefaults = $false
                hasPackage = $false; hasPackageFamilyName = $true
            }
            $familyOnly.Class | Should-Be 'residual'
            $familyOnly.Disposition | Should-Be 'report'
        }
        It 'flags anomalies from the class policy data' {
            $capability = Get-NRDisposition -Policy $script:defaults -Rule @{
                name = 'Microsoft.Foo-Out-Allow-AllCapabilities'
                inSystemDefaults = $false; hasPackage = $false
                hasPackageFamilyName = $true; program = 'C:\evil.exe'
                action = 'Block'; localPort = '4444'; owner = 'S-1-5-19'
            }
            $capability.Anomalies | Should-BeCollection @('absolute-program',
                'block-action', 'specific-port', 'unexpected-owner')
            foreach ($owner in 'S-1-5-18', 'S-1-5-21-1-2-3-1001',
                'S-1-12-1-1-2-3-4') {
                $normal = Get-NRDisposition -Policy $script:defaults -Rule @{
                    name = 'Microsoft.Foo-In-Allow-ServerCapability'
                    inSystemDefaults = $false; hasPackage = $false
                    hasPackageFamilyName = $true; program = 'Any'; action = 'Allow'
                    localPort = 'Any'; owner = $owner
                }
                $normal.Anomalies.Count | Should-Be 0
            }
            $guidPackage = Get-NRDisposition -Policy $script:defaults -Rule @{
                name = '{F1E06B95-E024-48AB-9CB0-66329FABF2A1}'
                inSystemDefaults = $false; hasPackage = $true; program = 'C:\x.exe'
            }
            $guidPackage.Anomalies | Should-BeCollection @('program-not-any')
            $hns = Get-NRDisposition -Policy $script:defaults -Rule @{
                name = 'HNS Container Networking - DNS - X - 0'
                inSystemDefaults = $false; hasPackage = $false
                interfaceAlias = 'Any'; program = 'Any'; service = 'Any'
            }
            $hns.Anomalies | Should-BeCollection @('no-interface')
            $ics = Get-NRDisposition -Policy $script:defaults -Rule @{
                name    = 'HNS Container Networking - DNS - X - 0'
                inSystemDefaults = $false; hasPackage = $false
                interfaceAlias = 'Any'; service = 'sharedaccess'
                program = 'C:\Windows\System32\svchost.exe'
            }
            $ics.Anomalies.Count | Should-Be 0
        }
        It 'lets a disposition override win without changing class' {
            $user = New-Set -Overrides @(@{ id = 'mine'
                    match                      = @{ nameRegex = 'AllCapabilities$' }
                    disposition = 'report'; baseline = $null
                })
            $merged = Merge-NRPolicy -UserPolicy $user -DefaultPolicy $script:defaults
            $result = Get-NRDisposition -Explain -Policy $merged -Rule @{
                name = 'Microsoft.Foo-Out-Allow-AllCapabilities'
                inSystemDefaults = $false; hasPackage = $false
                hasPackageFamilyName = $true; program = 'C:\evil.exe'
                action = 'Allow'; localPort = 'Any'; owner = 'S-1-5-18'
            }
            $result.PolicyId | Should-Be 'mine'
            $result.Disposition | Should-Be 'report'
            $result.Class | Should-Be 'capability'
            $result.ClassPolicyId | Should-Be 'capability'
            $result.Anomalies | Should-BeCollection @('absolute-program')
            $result.Evaluated.Count | Should-Be 3
            @($result.Evaluated | ForEach-Object { $_.List }) |
                Should-BeCollection @('classDefinitions', 'classDefinitions',
                    'dispositionOverrides')
        }
        It 'inherits the class baseline for a deviation override' {
            $classes = @(@{ id = 'base'; class = 'base-class'; match = @{}
                    disposition = 'deviation'; baseline = 'systemDefaults'; anomalies = @()
                })
            $deviation = New-Set -Classes $classes -Overrides @(
                @{ id = 'o'; match = @{}; disposition = 'deviation'; baseline = $null })
            $result = Get-NRDisposition -Policy $deviation -Rule @{ name = 'X' }
            $result.PolicyId | Should-Be 'o'
            $result.Baseline | Should-Be 'systemDefaults'
            $report = New-Set -Classes $classes -Overrides @(
                @{ id = 'o'; match = @{}; disposition = 'report'; baseline = $null })
            (Get-NRDisposition -Policy $report -Rule @{ name = 'X' }).Baseline |
                Should-BeNull
            $noClass = New-Set -Overrides @(
                @{ id = 'o'; match = @{}; disposition = 'deviation'; baseline = $null })
            { Get-NRDisposition -Policy $noClass -Rule @{ name = 'X' } } |
                Should-Throw
        }
        It 'lets a class definition redefine the class' {
            $policy = New-Set -Classes @(@{ id = 'mine'; class = 'mine-class'
                    disposition = 'ignore'; match = @{}; baseline = $null
                    anomalies = @(); identity = @{ target = 'name' }
                    garbage = @{ deletion = 'candidate'; checks = @() }
                    summary = @{ countDelta = $false }
                })
            $result = Get-NRDisposition -Policy $policy -Rule @{ name = 'X' }
            $result.Class | Should-Be 'mine-class'
            $result.Disposition | Should-Be 'ignore'
            $result.Identity['target'] | Should-Be 'name'
            $result.Garbage['deletion'] | Should-Be 'candidate'
            @($result.Garbage['checks']).Count | Should-Be 0
            $result.Summary['countDelta'] | Should-BeFalse
        }
        It 'falls through to the catch-all class definition' {
            $result = Get-NRDisposition -Explain -Policy $script:defaults -Rule @{
                name = '{9A929799-3A3C-4AAF-9CA0-93DD6A1AD353}'
                inSystemDefaults = $false; hasPackage = $false
            }
            $result.PolicyId | Should-Be 'residual'
            $result.Disposition | Should-Be 'report'
            $result.Class | Should-Be 'residual'
            $result.ClassPolicyId | Should-Be 'residual'
            $result.Identity['target'] | Should-Be 'displayName'
            $result.Evaluated.Count | Should-Be 6
        }
    }

    Describe 'Get-NRUnreachablePolicy implication' {
        It 'flags exact regex equality but not regex containment' {
            $policy = New-Set -Overrides @(
                @{ id = 'all'; match = @{ nameRegex = '.*' }; disposition = 'ignore' }
                @{ id = 'later'; match = @{ nameRegex = '^Foo' }; disposition = 'report' }
            )
            @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
            $policy = New-Set -Overrides @(
                @{ id = 'prefix'; match = @{ nameRegex = '^Contoso' }; disposition = 'ignore' }
                @{ id = 'later'; match = @{ nameRegex = '^Contoso\.App' }; disposition = 'report' }
                @{ id = 'other'; match = @{ nameRegex = '^Other' }; disposition = 'report' }
            )
            @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
            $policy = New-Set -Overrides @(
                @{ id = 'same'; match = @{ nameRegex = '^Foo' }; disposition = 'ignore' }
                @{ id = 'later'; match = @{ nameRegex = '^Foo'; direction = 'Inbound' }
                    disposition = 'report'
                }
            )
            @(Get-NRUnreachablePolicy -Policy $policy) | Should-BeCollection @('later')
        }
        It 'flags policies covered by both boolean values' {
            $policy = New-Set -Overrides @(
                @{ id = 'on'; match = @{ enabled = $true; direction = 'Inbound' }; disposition = 'ignore' }
                @{ id = 'off'; match = @{ enabled = $false; direction = 'Inbound' }; disposition = 'ignore' }
                @{ id = 'later'; match = @{ direction = 'Inbound' }; disposition = 'report' }
                @{ id = 'out'; match = @{ direction = 'Outbound' }; disposition = 'report' }
            )
            @(Get-NRUnreachablePolicy -Policy $policy) | Should-BeCollection @('later')
        }
        It 'does not claim unreachability it cannot prove' {
            $policy = New-Set -Overrides @(
                @{ id = 'a'; match = @{ nameRegex = 'Foo|Bar' }; disposition = 'ignore' }
                @{ id = 'b'; match = @{ nameRegex = '^Foo' }; disposition = 'report' }
                @{ id = 'c'; match = @{ direction = 'Inbound' }; disposition = 'ignore' }
                @{ id = 'd'; match = @{ direction = 'Outbound' }; disposition = 'report' }
            )
            @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
            $policy = New-Set -Overrides @(
                @{ id = 'a'; match = @{ direction = 'bound' }; disposition = 'ignore' }
                @{ id = 'b'; match = @{ direction = 'Inbound' }; disposition = 'report' }
                @{ id = 'c'; match = @{ enabled = $true }; disposition = 'ignore' }
                @{ id = 'd'; match = @{ nameRegex = '^Foo' }; disposition = 'report' }
            )
            @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
            $policy = New-Set -Overrides @(
                @{ id = 'a'; match = @{ nameRegex = 'Contoso$' }; disposition = 'ignore' }
                @{ id = 'b'; match = @{ nameRegex = 'Contoso' }; disposition = 'report' }
            )
            @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
            $policy = New-Set -Overrides @(
                @{ id = 'a'; match = @{ direction = 'True' }; disposition = 'ignore' }
                @{ id = 'b'; match = @{ direction = 'False' }; disposition = 'ignore' }
                @{ id = 'c'; match = @{ direction = 'Inbound' }; disposition = 'report' }
            )
            @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
            $policy = New-Set -Overrides @(
                @{ id = 'a'; match = @{ direction = 'True' }; disposition = 'ignore' }
                @{ id = 'b'; match = @{ direction = 'False' }; disposition = 'ignore' }
                @{ id = 'c'; match = @{ nameRegex = '^Foo' }; disposition = 'report' }
            )
            @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
            # One-way coverage of two different boolean fields is not a split.
            $policy = New-Set -Overrides @(
                @{ id = 'a'; match = @{ hasPackage = $true; direction = 'Inbound' }
                    disposition = 'ignore'
                }
                @{ id = 'b'; match = @{ hasGroupPackageName = $false
                        direction                           = 'Inbound'
                    }
                    disposition = 'ignore'
                }
                @{ id = 'c'; match = @{ direction = 'Inbound' }; disposition = 'report' }
            )
            @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
        }
    }

    Describe 'Test-NRPolicySet class and anomalies' {
        It 'reports unknown keys, empty class, and class in match' {
            $policy = New-Set -Classes @(
                @{ id = 'a'; class = 'a-class'; match = @{}; disposition = 'ignore'
                    baseline = $null; classes = @()
                }
                @{ id = 'b'; class = ''; match = @{}; disposition = 'ignore'
                    baseline = $null
                }
            ) -Overrides @(
                @{ id = 'c'; match = @{ class = 'capability' }
                    disposition = 'ignore'; baseline = $null
                    class = 'nope'; anomalies = @()
                }
                @{ id = 'd'; match = @{ not = @{ class = 'capability' } }
                    disposition = 'ignore'; baseline = $null
                }
            )
            $policy['unknownKeys'] = @('policies')
            @(Test-NRPolicySet -Policy $policy | Sort-Object) | Should-BeCollection @(
                "class definition 'a': unknown key 'classes'"
                "class definition 'b': class must not be empty"
                "disposition override 'c': 'class' cannot be used in a policy match"
                "disposition override 'c': unknown key 'anomalies'"
                "disposition override 'c': unknown key 'class'"
                "disposition override 'd': 'class' cannot be used in a policy match"
                "unknown policy key 'policies'"
            )
        }
        It 'reports anomaly shape errors' {
            $policy = New-Set -Classes @(
                @{ id = 'b'; class = 'b-class'; match = @{}; disposition = 'ignore'
                    baseline  = $null
                    anomalies = @(
                        @{ name = 'odd'; match = @{ nope = 1 } }
                        @{ name = 'odd'; match = @{} }
                        @{ name = ''; match = @{} }
                    )
                }
            ) -Overrides @(
                @{ id = 'a'; match = @{}; disposition = 'ignore'; baseline = $null
                    anomalies = @(@{ name = 'odd'; match = @{} })
                }
            )
            Test-NRPolicySet -Policy $policy | Should-BeCollection @(
                "class definition 'b' anomaly 'odd': unknown predicate field 'nope'"
                "class definition 'b': anomaly names must be unique and non-empty"
                "class definition 'b': anomaly names must be unique and non-empty"
                "disposition override 'a': unknown key 'anomalies'"
            )
        }
        It 'does not shadow across the two lists' {
            $policy = New-Set -Classes @(
                @{ id = 'later'; class = 'later-class'; match = @{}
                    disposition = 'report'; baseline = $null
                }
            ) -Overrides @(
                @{ id = 'broad'; match = @{}; disposition = 'ignore'; baseline = $null }
            )
            @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
            $policy = New-Set -Classes @(
                @{ id = 'broad'; class = 'broad-class'; match = @{}
                    disposition = 'ignore'; baseline = $null
                }
                @{ id = 'later'; class = 'later-class'; match = @{}
                    disposition = 'report'; baseline = $null
                }
            )
            Get-NRUnreachablePolicy -Policy $policy | Should-BeCollection @('later')
        }
    }

    Describe 'Test-NRPolicySet class sections and catch-all' {
        It 'reports unknown identity, garbage, and summary values' {
            $policy = New-Set -Classes @(
                @{ id = 'a'; class = 'a-class'; match = @{}; disposition = 'report'
                    baseline = $null
                    identity = @{ target = 'moon'; fallback = 'sun'; extra = 1 }
                    garbage  = @{ deletion = 'shred'; checks = @('duplicate', 'nope')
                        fallback = 'name'
                    }
                    summary  = @{ countDelta = 'yes'; extra = 1 }
                }
            ) -Overrides @(
                @{ id = 'b'; match = @{}; disposition = 'report'; baseline = $null
                    identity = @{ target = 'moon' }
                    garbage = @{}; summary = @{}
                }
            )
            @(Test-NRPolicySet -Policy $policy | Sort-Object) | Should-BeCollection @(
                "class definition 'a': summary countDelta must be true or false"
                "class definition 'a': unknown garbage check 'nope'"
                "class definition 'a': unknown garbage deletion 'shred'"
                "class definition 'a': unknown identity fallback 'sun'"
                "class definition 'a': unknown identity target 'moon'"
                "class definition 'a': unknown key 'garbage.fallback'"
                "class definition 'a': unknown key 'identity.extra'"
                "class definition 'a': unknown key 'summary.extra'"
                "disposition override 'b': unknown key 'garbage'"
                "disposition override 'b': unknown key 'identity'"
                "disposition override 'b': unknown key 'summary'"
            )
        }
        It 'reports missing required section keys' {
            $policy = New-Set -Classes @(
                @{ id = 'a'; class = 'a-class'; match = @{}; disposition = 'report'
                    baseline = $null; identity = @{}
                    garbage = @{ checks = @() }; summary = @{}
                }
            ) -Overrides @()
            Test-NRPolicySet -Policy $policy | Should-BeCollection @(
                "class definition 'a': missing required key 'identity.target'"
                "class definition 'a': missing required key 'garbage.deletion'"
                "class definition 'a': missing required key 'summary.countDelta'"
                "class definition 'a': unknown identity target ''"
                "class definition 'a': unknown garbage deletion ''"
                "class definition 'a': summary countDelta must be true or false"
            )
        }
        It 'requires a catch-all class definition' {
            $merged = Merge-NRPolicy -UserPolicy (New-Set) `
                -DefaultPolicy $script:defaults -DisabledDefaultId @('residual')
            Test-NRPolicySet -Policy $merged -DefaultPolicy $script:defaults `
                -DisabledDefaultId @('residual') | Should-BeCollection @(
                'classDefinitions must include a catch-all definition (empty match) so every rule can be classified')
            { Get-NRDisposition -Policy $merged -Rule @{
                    name = 'Plain'; inSystemDefaults = $false; hasPackage = $false
                } } |
                Should-Throw '*catch-all*'
        }
        It 'reads identity, garbage, and summary from a policy file' {
            $path = Join-Path $TestDrive 'sections.json'
            @{ classDefinitions      = @(
                    @{ id = 'mine'; class = 'mine-class'; disposition = 'ignore'
                        match = @{}; identity = @{ target = 'program' }
                        garbage = @{ deletion = 'reportOnly'; checks = @('programExists') }
                        summary = @{ countDelta = $true }
                    } )
                dispositionOverrides = @()
            } |
                ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path
            $result = Read-NRPolicyFile -Path $path
            $result.classDefinitions[0].identity['target'] | Should-Be 'program'
            $result.classDefinitions[0].garbage['deletion'] | Should-Be 'reportOnly'
            @($result.classDefinitions[0].garbage['checks']) |
                Should-BeCollection @('programExists')
            $result.classDefinitions[0].summary['countDelta'] | Should-BeTrue
            @(Test-NRPolicySet -Policy @{ classDefinitions = @($result.classDefinitions)
                    dispositionOverrides                   = @()
                }).Count | Should-Be 0
            $barePath = Join-Path $TestDrive 'bare.json'
            @{ classDefinitions      = @(
                    @{ id = 'bare'; class = 'bare-class'; disposition = 'report'; match = @{} }
                    @{ id = 'one-check'; class = 'one-class'; disposition = 'report'
                        match   = @{ nameRegex = 'One' }
                        garbage = @{ deletion = 'candidate'; checks = 'duplicate' }
                    }
                    @{ id = 'null-sections'; class = 'null-class'; disposition = 'report'
                        match = @{ nameRegex = 'Null' }; identity = $null
                        garbage = $null; summary = $null
                    }
                    @{ id = 'scalar-sections'; class = 'scalar-class'; disposition = 'report'
                        match = @{ nameRegex = 'Scalar' }; identity = 'oops'
                        garbage = 'oops'; summary = 'oops'
                    }
                    @{ id = 'identity-checks'; class = 'checks-class'; disposition = 'report'
                        match    = @{ nameRegex = 'Checks' }
                        identity = @{ target = 'name'; checks = 'duplicate' }
                    } )
                dispositionOverrides = @(
                    @{ id = 'ov'; disposition = 'ignore'; match = @{}
                        identity = @{ target = 'program' }
                    } )
            } |
                ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $barePath
            $bare = Read-NRPolicyFile -Path $barePath
            $bare.classDefinitions[0].identity['target'] | Should-Be 'name'
            $bare.classDefinitions[0].garbage['deletion'] | Should-Be 'candidate'
            @($bare.classDefinitions[0].garbage['checks']).Count | Should-Be 0
            $bare.classDefinitions[0].summary['countDelta'] | Should-BeFalse
            ($bare.classDefinitions[1].garbage['checks'] -is [array]) | Should-BeTrue
            @($bare.classDefinitions[1].garbage['checks']) |
                Should-BeCollection @('duplicate')
            $bare.classDefinitions[2].identity['target'] | Should-Be 'name'
            $bare.classDefinitions[2].garbage['deletion'] | Should-Be 'candidate'
            $bare.classDefinitions[2].summary['countDelta'] | Should-BeFalse
            ($bare.classDefinitions[3].identity -is
            [System.Collections.IDictionary]) | Should-BeTrue
            $bare.classDefinitions[3].identity.Count | Should-Be 0
            $bare.classDefinitions[3].garbage.Count | Should-Be 0
            $bare.classDefinitions[3].summary.Count | Should-Be 0
            ($bare.classDefinitions[4].identity['checks'] -is [string]) |
                Should-BeTrue
            @($bare.dispositionOverrides[0].presentKeys) -contains 'identity' |
                Should-BeTrue
            $disposition = Get-NRDisposition -Rule @{ name = 'Anything' } -Policy @{
                classDefinitions     = @($bare.classDefinitions)
                dispositionOverrides = @()
            }
            $disposition.Identity['target'] | Should-Be 'name'
            $disposition.Garbage['deletion'] | Should-Be 'candidate'
            @($disposition.Garbage['checks']).Count | Should-Be 0
            $disposition.Summary['countDelta'] | Should-BeFalse
        }
        It 'returns the class definition sections in the disposition' {
            $policy = New-Set -Classes @(@{ id = 'mine'; class = 'mine-class'
                    disposition = 'report'; match = @{}; baseline = $null
                    anomalies = @(); identity = @{ target = 'program' }
                    garbage = @{ deletion = 'reportOnly'; checks = @('programExists') }
                    summary = @{ countDelta = $true }
                })
            $result = Get-NRDisposition -Policy $policy -Rule @{ name = 'X' }
            $result.Identity['target'] | Should-Be 'program'
            $result.Garbage['deletion'] | Should-Be 'reportOnly'
            @($result.Garbage['checks']) | Should-BeCollection @('programExists')
            $result.Summary['countDelta'] | Should-BeTrue
        }
    }

    Describe 'spec and default policy consistency' {
        BeforeAll {
            function ConvertTo-CanonicalJson {
                param([object] $Value)
                if ($Value -is [System.Collections.IDictionary]) {
                    $sorted = [ordered]@{}
                    foreach ($key in @($Value.Keys | Sort-Object)) {
                        $sorted[$key] = ConvertTo-CanonicalJson $Value[$key]
                    }
                    return $sorted
                }
                if ($Value -is [array]) {
                    return @($Value | ForEach-Object { ConvertTo-CanonicalJson $_ })
                }
                $Value
            }
            function Get-SpecTableRow {
                param([string] $Section)
                foreach ($line in ($Section -split "`n")) {
                    if ($line -notmatch '^\|' -or $line -match '^\| ---') { continue }
                    $cells = @(($line -replace '\\\|', "`u{1}") -split '\|' |
                            Select-Object -Skip 1 | Select-Object -SkipLast 1 |
                            ForEach-Object { ($_ -replace "`u{1}", '|').Trim() })
                    , $cells
                }
            }
            function ConvertFrom-SpecMatchCell {
                param([string] $Cell)
                $json = $Cell.Trim('`')
                (ConvertTo-CanonicalJson ($json | ConvertFrom-Json -AsHashtable)) |
                    ConvertTo-Json -Compress -Depth 8
            }
            $script:spec = Get-Content -LiteralPath "$PSScriptRoot/../docs/spec.md" -Raw
        }
        It 'keeps the spec class table in sync with the defaults' {
            $section = ($script:spec -split '## 3\.')[0]
            $rows = @(Get-SpecTableRow $section | Select-Object -Skip 1)
            $rows.Count | Should-Be $script:defaults.classDefinitions.Count
            for ($i = 0; $i -lt $script:defaults.classDefinitions.Count; $i++) {
                $item = $script:defaults.classDefinitions[$i]
                $rows[$i][0] | Should-Be $item.id
                $rows[$i][1] | Should-Be $item.class
                ConvertFrom-SpecMatchCell $rows[$i][3] | Should-Be (
                    (ConvertTo-CanonicalJson $item.match) |
                        ConvertTo-Json -Compress -Depth 8)
                $rows[$i][4] | Should-Be $item.disposition
                $baseline = if ($rows[$i][5] -eq '（なし）') { $null } else { $rows[$i][5] }
                $baseline | Should-Be $item.baseline
                foreach ($pair in @(@(6, 'identity'), @(7, 'garbage'), @(8, 'summary'))) {
                    ConvertFrom-SpecMatchCell $rows[$i][$pair[0]] | Should-Be (
                        (ConvertTo-CanonicalJson $item[$pair[1]]) |
                            ConvertTo-Json -Compress -Depth 8)
                }
            }
            $script:defaults.dispositionOverrides.Count | Should-Be 0
        }
        It 'keeps the spec garbage table in sync with the defaults' {
            $section = (($script:spec -split '## 10\.')[1] -split '## 11\.')[0]
            $rows = @(Get-SpecTableRow $section | Select-Object -Skip 1)
            $rows.Count | Should-Be $script:defaults.classDefinitions.Count
            for ($i = 0; $i -lt $script:defaults.classDefinitions.Count; $i++) {
                $item = $script:defaults.classDefinitions[$i]
                $rows[$i][0] | Should-Be $item.id
                $rows[$i][1] | Should-Be $item.garbage['deletion']
                ConvertFrom-SpecMatchCell $rows[$i][2] | Should-Be (
                    (ConvertTo-CanonicalJson @($item.garbage['checks'])) |
                        ConvertTo-Json -Compress -Depth 8)
            }
        }
        It 'keeps the spec anomaly table in sync with the defaults' {
            $section = (($script:spec -split '### 3\.2')[1] -split '## 4\.')[0]
            $rows = @(Get-SpecTableRow $section | Select-Object -Skip 1)
            $expected = @($script:defaults.classDefinitions | ForEach-Object {
                    $class = $_.class
                    $_.anomalies | ForEach-Object {
                        [pscustomobject]@{ Class = $class; Name = $_.name; Match = $_.match } }
                })
            $rows.Count | Should-Be $expected.Count
            for ($i = 0; $i -lt $expected.Count; $i++) {
                $rows[$i][0] | Should-Be $expected[$i].Class
                $rows[$i][1].Trim('`') | Should-Be $expected[$i].Name
                ConvertFrom-SpecMatchCell $rows[$i][3] | Should-Be (
                    (ConvertTo-CanonicalJson $expected[$i].Match) |
                        ConvertTo-Json -Compress -Depth 8)
            }
        }
    }
}
