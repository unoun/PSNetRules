BeforeAll {
    Import-Module "$PSScriptRoot/../src/PSNetRules.Policy.psm1" -Force -DisableNameChecking
    $script:defaults = @(Get-NRDefaultPolicy)
}

Describe 'Get-NRDefaultPolicy' {
    It 'loads the bundled defaults in order' {
        @($script:defaults | ForEach-Object { $_.id }) |
            Should-BeCollection @('inbox', 'capability', 'guid-package',
                'guid-program', 'hns')
        @($script:defaults | ForEach-Object { $_.class }) |
            Should-BeCollection @('inbox', 'capability', 'guid-package',
                'guid-program', 'hns')
        $script:defaults[0].disposition | Should-Be 'deviation'
        $script:defaults[0].baseline | Should-Be 'systemDefaults'
        $script:defaults[1].disposition | Should-Be 'ignore'
        $script:defaults[1].baseline | Should-BeNull
        @($script:defaults[1].anomalies | ForEach-Object { $_.name }) |
            Should-BeCollection @('absolute-program', 'block-action',
                'specific-port', 'unexpected-owner')
    }
    It 'validates cleanly' {
        @(Test-NRPolicySet -Policy $script:defaults -DefaultPolicy $script:defaults).Count |
            Should-Be 0
    }
}

Describe 'Merge-NRPolicy' {
    It 'puts user policies before defaults' {
        $user = @(@{ id = 'mine'; match = @{}; disposition = 'report'; baseline = $null })
        $merged = @(Merge-NRPolicy -UserPolicy $user -DefaultPolicy $script:defaults)
        @($merged | ForEach-Object { $_.id }) |
            Should-BeCollection @('mine', 'inbox', 'capability', 'guid-package',
            'guid-program', 'hns')
    }
    It 'replaces a default with a user policy of the same id' {
        $user = @(@{ id = 'capability'; match = @{}; disposition = 'report'; baseline = $null })
        $merged = @(Merge-NRPolicy -UserPolicy $user -DefaultPolicy $script:defaults)
        @($merged | ForEach-Object { $_.id }) |
            Should-BeCollection @('capability', 'inbox', 'guid-package',
            'guid-program', 'hns')
        $merged[0].disposition | Should-Be 'report'
    }
    It 'drops disabled defaults' {
        $merged = @(Merge-NRPolicy -UserPolicy @() -DefaultPolicy $script:defaults `
                -DisabledDefaultId @('hns', 'capability'))
        @($merged | ForEach-Object { $_.id }) |
            Should-BeCollection @('inbox', 'guid-package', 'guid-program')
    }
}

Describe 'Read-NRPolicyFile' {
    It 'reads user policies and disabled ids' {
        $path = Join-Path $TestDrive 'policies.json'
        @{
            disabledDefaultIds = @('hns')
            policies           = @(
                @{ id = 'mine'; class = 'mine-class'; disposition = 'manage'
                    match = @{ direction = 'Inbound'; not = @{ action = 'Block' } }
                    anomalies = @(@{ name = 'odd'; match = @{ enabled = $false } }) }
            )
        } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path
        $result = Read-NRPolicyFile -Path $path
        $result.DisabledDefaultIds | Should-BeCollection @('hns')
        $result.Policies.Count | Should-Be 1
        $result.Policies[0].id | Should-Be 'mine'
        $result.Policies[0].match['direction'] | Should-Be 'Inbound'
        $result.Policies[0].match['not']['action'] | Should-Be 'Block'
        $result.Policies[0].class | Should-Be 'mine-class'
        $result.Policies[0].anomalies[0].name | Should-Be 'odd'
        $result.Policies[0].anomalies[0].match['enabled'] | Should-BeFalse
        $result.Policies[0].baseline | Should-BeNull
    }
}

Describe 'Test-NRPolicySet' {
    It 'reports duplicate ids' {
        $policy = @(
            @{ id = 'a'; match = @{}; disposition = 'ignore'; baseline = $null }
            @{ id = 'a'; match = @{}; disposition = 'report'; baseline = $null }
        )
        Test-NRPolicySet -Policy $policy | Should-BeCollection @("duplicate policy id 'a'")
    }
    It 'reports unknown dispositions and baselines' {
        $policy = @(
            @{ id = 'a'; match = @{}; disposition = 'shrug'; baseline = $null }
            @{ id = 'b'; match = @{}; disposition = 'deviation'; baseline = 'moon' }
        )
        Test-NRPolicySet -Policy $policy | Should-BeCollection @(
            "policy 'a': unknown disposition 'shrug'"
            "policy 'b': unsupported baseline 'moon'"
        )
    }
    It 'reports predicate errors with the policy id' {
        $policy = @(@{ id = 'a'; match = @{ nope = 1 }; disposition = 'ignore'; baseline = $null })
        Test-NRPolicySet -Policy $policy |
            Should-BeCollection @("policy 'a': unknown predicate field 'nope'")
    }
    It 'accepts disabled ids that name a default' {
        @(Test-NRPolicySet -Policy @() -DefaultPolicy $script:defaults `
                -DisabledDefaultId @('hns')).Count | Should-Be 0
    }
    It 'reports disabled ids that name no default' {
        Test-NRPolicySet -Policy @() -DefaultPolicy $script:defaults `
            -DisabledDefaultId @('ghost') |
            Should-BeCollection @("disabledDefaultIds names unknown default policy 'ghost'")
    }
}

Describe 'Get-NRUnreachablePolicy' {
    It 'flags policies shadowed by an earlier subset' {
        $policy = @(
            @{ id = 'broad'; match = @{ direction = 'Inbound' }; disposition = 'ignore'; baseline = $null }
            @{ id = 'narrow'; match = @{ direction = 'Inbound'; action = 'Allow' }; disposition = 'report'; baseline = $null }
            @{ id = 'other'; match = @{ direction = 'Outbound' }; disposition = 'report'; baseline = $null }
        )
        Get-NRUnreachablePolicy -Policy $policy | Should-BeCollection @('narrow')
    }
    It 'flags everything after a match-all policy' {
        $policy = @(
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
            hasPackageFamily = $true; program = 'Any'; action = 'Allow'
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
            name = '{F1E06B95-E024-48AB-9CB0-66329FABF2A1}'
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
            name = 'Microsoft.Foo-Out-Allow-AllCapabilities'
            inSystemDefaults = $false; hasPackage = $false
            hasPackageFamily = $false
        }
        $nameOnly.Class | Should-Be 'residual'
        $nameOnly.Disposition | Should-Be 'report'
        $nameOnly.Anomalies.Count | Should-Be 0
        $familyOnly = Get-NRDisposition -Policy $script:defaults -Rule @{
            name = 'SomePlainName'; inSystemDefaults = $false
            hasPackage = $false; hasPackageFamily = $true
        }
        $familyOnly.Class | Should-Be 'residual'
        $familyOnly.Disposition | Should-Be 'report'
    }
    It 'flags anomalies from the class policy data' {
        $capability = Get-NRDisposition -Policy $script:defaults -Rule @{
            name = 'Microsoft.Foo-Out-Allow-AllCapabilities'
            inSystemDefaults = $false; hasPackage = $false
            hasPackageFamily = $true; program = 'C:\evil.exe'
            action = 'Block'; localPort = '4444'; owner = 'S-1-5-19'
        }
        $capability.Anomalies | Should-BeCollection @('absolute-program',
            'block-action', 'specific-port', 'unexpected-owner')
        foreach ($owner in 'S-1-5-18', 'S-1-5-21-1-2-3-1001',
            'S-1-12-1-1-2-3-4') {
            $normal = Get-NRDisposition -Policy $script:defaults -Rule @{
                name = 'Microsoft.Foo-In-Allow-ServerCapability'
                inSystemDefaults = $false; hasPackage = $false
                hasPackageFamily = $true; program = 'Any'; action = 'Allow'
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
            name = 'HNS Container Networking - DNS - X - 0'
            inSystemDefaults = $false; hasPackage = $false
            interfaceAlias = 'Any'; service = 'sharedaccess'
            program = 'C:\Windows\System32\svchost.exe'
        }
        $ics.Anomalies.Count | Should-Be 0
    }
    It 'lets a disposition-only policy override without changing class' {
        $user = @(@{ id = 'mine'; match = @{ nameRegex = 'AllCapabilities$' }
                disposition = 'report'; baseline = $null })
        $merged = @(Merge-NRPolicy -UserPolicy $user -DefaultPolicy $script:defaults)
        $result = Get-NRDisposition -Explain -Policy $merged -Rule @{
            name = 'Microsoft.Foo-Out-Allow-AllCapabilities'
            inSystemDefaults = $false; hasPackage = $false
            hasPackageFamily = $true; program = 'C:\evil.exe'
            action = 'Allow'; localPort = 'Any'; owner = 'S-1-5-18'
        }
        $result.PolicyId | Should-Be 'mine'
        $result.Disposition | Should-Be 'report'
        $result.Class | Should-Be 'capability'
        $result.ClassPolicyId | Should-Be 'capability'
        $result.Anomalies | Should-BeCollection @('absolute-program')
        $result.Evaluated.Count | Should-Be 3
    }
    It 'lets a class-bearing policy redefine the class' {
        $policy = @(@{ id = 'mine'; class = 'mine-class'; disposition = 'manage'
                match = @{}; baseline = $null; anomalies = @() })
        $result = Get-NRDisposition -Policy $policy -Rule @{ name = 'X' }
        $result.Class | Should-Be 'mine-class'
        $result.Disposition | Should-Be 'manage'
    }
    It 'reports rules no policy matches' {
        $result = Get-NRDisposition -Explain -Policy $script:defaults -Rule @{
            name = '{9A929799-3A3C-4AAF-9CA0-93DD6A1AD353}'
            inSystemDefaults = $false; hasPackage = $false
        }
        $result.PolicyId | Should-BeNull
        $result.Disposition | Should-Be 'report'
        $result.Class | Should-Be 'residual'
        $result.ClassPolicyId | Should-BeNull
        $result.Evaluated.Count | Should-Be 5
    }
}

Describe 'Get-NRUnreachablePolicy implication' {
    It 'flags policies shadowed by a universal or literal regex' {
        $policy = @(
            @{ id = 'all'; match = @{ nameRegex = '.*' }; disposition = 'ignore' }
            @{ id = 'later'; match = @{ nameRegex = '^Foo' }; disposition = 'report' }
        )
        @(Get-NRUnreachablePolicy -Policy $policy) | Should-BeCollection @('later')
        $policy = @(
            @{ id = 'prefix'; match = @{ nameRegex = '^Contoso' }; disposition = 'ignore' }
            @{ id = 'later'; match = @{ nameRegex = '^Contoso\.App' }; disposition = 'report' }
            @{ id = 'other'; match = @{ nameRegex = '^Other' }; disposition = 'report' }
        )
        @(Get-NRUnreachablePolicy -Policy $policy) | Should-BeCollection @('later')
    }
    It 'flags policies covered by both boolean values' {
        $policy = @(
            @{ id = 'on'; match = @{ enabled = $true; direction = 'Inbound' }; disposition = 'ignore' }
            @{ id = 'off'; match = @{ enabled = $false; direction = 'Inbound' }; disposition = 'ignore' }
            @{ id = 'later'; match = @{ direction = 'Inbound' }; disposition = 'report' }
            @{ id = 'out'; match = @{ direction = 'Outbound' }; disposition = 'report' }
        )
        @(Get-NRUnreachablePolicy -Policy $policy) | Should-BeCollection @('later')
    }
    It 'does not claim unreachability it cannot prove' {
        $policy = @(
            @{ id = 'a'; match = @{ nameRegex = 'Foo|Bar' }; disposition = 'ignore' }
            @{ id = 'b'; match = @{ nameRegex = '^Foo' }; disposition = 'report' }
            @{ id = 'c'; match = @{ direction = 'Inbound' }; disposition = 'ignore' }
            @{ id = 'd'; match = @{ direction = 'Outbound' }; disposition = 'report' }
        )
        @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
        $policy = @(
            @{ id = 'a'; match = @{ direction = 'bound' }; disposition = 'ignore' }
            @{ id = 'b'; match = @{ direction = 'Inbound' }; disposition = 'report' }
            @{ id = 'c'; match = @{ enabled = $true }; disposition = 'ignore' }
            @{ id = 'd'; match = @{ nameRegex = '^Foo' }; disposition = 'report' }
        )
        @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
        $policy = @(
            @{ id = 'a'; match = @{ nameRegex = 'Contoso$' }; disposition = 'ignore' }
            @{ id = 'b'; match = @{ nameRegex = 'Contoso' }; disposition = 'report' }
        )
        @(Get-NRUnreachablePolicy -Policy $policy) | Should-BeCollection @('b')
        $policy = @(
            @{ id = 'a'; match = @{ direction = 'True' }; disposition = 'ignore' }
            @{ id = 'b'; match = @{ direction = 'False' }; disposition = 'ignore' }
            @{ id = 'c'; match = @{ direction = 'Inbound' }; disposition = 'report' }
        )
        @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
        $policy = @(
            @{ id = 'a'; match = @{ direction = 'True' }; disposition = 'ignore' }
            @{ id = 'b'; match = @{ direction = 'False' }; disposition = 'ignore' }
            @{ id = 'c'; match = @{ nameRegex = '^Foo' }; disposition = 'report' }
        )
        @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
    }
}

Describe 'Test-NRPolicySet class and anomalies' {
    It 'reports unknown keys, empty class, and class in match' {
        $policy = @(
            @{ id = 'a'; match = @{}; disposition = 'ignore'; baseline = $null
                unknownKeys = @('classes') }
            @{ id = 'b'; class = ''; match = @{}; disposition = 'ignore'
                baseline = $null }
            @{ id = 'c'; match = @{ class = 'capability' }
                disposition = 'ignore'; baseline = $null }
            @{ id = 'd'; match = @{ not = @{ class = 'capability' } }
                disposition = 'ignore'; baseline = $null }
        )
        Test-NRPolicySet -Policy $policy | Should-BeCollection @(
            "policy 'a': unknown key 'classes'"
            "policy 'b': class must not be empty"
            "policy 'c': 'class' cannot be used in a policy match"
            "policy 'd': 'class' cannot be used in a policy match"
        )
    }
    It 'reports anomaly shape errors' {
        $policy = @(
            @{ id = 'a'; match = @{}; disposition = 'ignore'; baseline = $null
                anomalies = @(@{ name = 'odd'; match = @{} }) }
            @{ id = 'b'; class = 'b-class'; match = @{}; disposition = 'ignore'
                baseline = $null
                anomalies = @(
                    @{ name = 'odd'; match = @{ nope = 1 } }
                    @{ name = 'odd'; match = @{} }
                    @{ name = ''; match = @{} }
                ) }
        )
        Test-NRPolicySet -Policy $policy | Should-BeCollection @(
            "policy 'a': anomalies need a class"
            "policy 'b' anomaly 'odd': unknown predicate field 'nope'"
            "policy 'b': anomaly names must be unique and non-empty"
            "policy 'b': anomaly names must be unique and non-empty"
        )
    }
    It 'does not shadow a class policy behind a disposition-only policy' {
        $policy = @(
            @{ id = 'broad'; match = @{}; disposition = 'ignore'; baseline = $null }
            @{ id = 'later'; class = 'later-class'; match = @{}
                disposition = 'report'; baseline = $null }
        )
        @(Get-NRUnreachablePolicy -Policy $policy).Count | Should-Be 0
        $policy[0]['class'] = 'broad-class'
        Get-NRUnreachablePolicy -Policy $policy | Should-BeCollection @('later')
    }
}

Describe 'spec and default policy consistency' {
    It 'keeps the spec class table in sync with the defaults' {
        $spec = Get-Content -LiteralPath "$PSScriptRoot/../docs/spec.md" -Raw
        $section = ($spec -split '## 3\.')[0]
        $classes = @([regex]::Matches($section, '(?m)^\| ([a-z][a-z-]*) \|') |
            ForEach-Object { $_.Groups[1].Value })
        $classes | Should-BeCollection @(
            @($script:defaults | ForEach-Object { $_.class }) + 'residual')
    }
    It 'keeps the spec anomaly table in sync with the defaults' {
        $spec = Get-Content -LiteralPath "$PSScriptRoot/../docs/spec.md" -Raw
        $section = (($spec -split '### 3\.2')[1] -split '## 4\.')[0]
        $rows = @([regex]::Matches($section,
                '(?m)^\| ([a-z-]+) \| `([a-z-]+)` \|') |
            ForEach-Object { "$($_.Groups[1].Value)/$($_.Groups[2].Value)" })
        $expected = @($script:defaults | ForEach-Object {
                $class = $_.class
                $_.anomalies | ForEach-Object { "$class/$($_.name)" }
            })
        $rows | Should-BeCollection $expected
    }
}
