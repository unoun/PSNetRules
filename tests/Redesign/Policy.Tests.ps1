BeforeAll {
    Import-Module "$PSScriptRoot/../../src/Redesign/PSNetRules.Policy.psm1" -Force -DisableNameChecking
    $script:defaults = @(Get-NRDefaultPolicy)
}

Describe 'Get-NRDefaultPolicy' {
    It 'loads the bundled defaults in order' {
        @($script:defaults | ForEach-Object { $_.id }) |
            Should-BeCollection @('inbox', 'capability', 'guid-package', 'hns')
        $script:defaults[0].disposition | Should-Be 'deviation'
        $script:defaults[0].baseline | Should-Be 'systemDefaults'
        $script:defaults[1].disposition | Should-Be 'ignore'
        $script:defaults[1].baseline | Should-BeNull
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
            Should-BeCollection @('mine', 'inbox', 'capability', 'guid-package', 'hns')
    }
    It 'replaces a default with a user policy of the same id' {
        $user = @(@{ id = 'capability'; match = @{}; disposition = 'report'; baseline = $null })
        $merged = @(Merge-NRPolicy -UserPolicy $user -DefaultPolicy $script:defaults)
        @($merged | ForEach-Object { $_.id }) |
            Should-BeCollection @('capability', 'inbox', 'guid-package', 'hns')
        $merged[0].disposition | Should-Be 'report'
    }
    It 'drops disabled defaults' {
        $merged = @(Merge-NRPolicy -UserPolicy @() -DefaultPolicy $script:defaults `
                -DisabledDefaultId @('hns', 'capability'))
        @($merged | ForEach-Object { $_.id }) | Should-BeCollection @('inbox', 'guid-package')
    }
}

Describe 'Read-NRPolicyFile' {
    It 'reads user policies and disabled ids' {
        $path = Join-Path $TestDrive 'policies.json'
        @{
            disabledDefaultIds = @('hns')
            policies           = @(
                @{ id = 'mine'; match = @{ direction = 'Inbound' }; disposition = 'manage' }
            )
        } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path
        $result = Read-NRPolicyFile -Path $path
        $result.DisabledDefaultIds | Should-BeCollection @('hns')
        $result.Policies.Count | Should-Be 1
        $result.Policies[0].id | Should-Be 'mine'
        $result.Policies[0].match['direction'] | Should-Be 'Inbound'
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

        $capability = Get-NRDisposition -Explain -Policy $script:defaults -Rule @{
            name = 'Microsoft.Foo-Out-Allow-AllCapabilities'
            inSystemDefaults = $false; hasPackage = $false
        }
        $capability.PolicyId | Should-Be 'capability'
        $capability.Disposition | Should-Be 'ignore'
        $capability.Evaluated.Count | Should-Be 2
        $capability.Evaluated[0].Matched | Should-BeFalse
        $capability.Evaluated[1].Matched | Should-BeTrue
        $capability.Evaluated[1].Conditions[0].Field | Should-Be 'nameRegex'

        $guidPackage = Get-NRDisposition -Policy $script:defaults -Rule @{
            name = '{F1E06B95-E024-48AB-9CB0-66329FABF2A1}'
            inSystemDefaults = $false; hasPackage = $true
        }
        $guidPackage.PolicyId | Should-Be 'guid-package'
        $guidPackage.Evaluated.Count | Should-Be 0

        $hns = Get-NRDisposition -Policy $script:defaults -Rule @{
            name = 'HNS Container Networking - DNS (UDP-In) - X - 0'
            inSystemDefaults = $false; hasPackage = $false
        }
        $hns.PolicyId | Should-Be 'hns'
    }
    It 'reports rules no policy matches' {
        $result = Get-NRDisposition -Explain -Policy $script:defaults -Rule @{
            name = '{9A929799-3A3C-4AAF-9CA0-93DD6A1AD353}'
            inSystemDefaults = $false; hasPackage = $false
        }
        $result.PolicyId | Should-BeNull
        $result.Disposition | Should-Be 'report'
        $result.Evaluated.Count | Should-Be 4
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
