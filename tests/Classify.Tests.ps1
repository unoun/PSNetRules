BeforeAll {
    Import-Module "$PSScriptRoot/../src/PSNetRules.Classify.psm1" -Force -DisableNameChecking
}

Describe 'Get-NRRuleClass' {
    It 'classifies inbox by SystemDefaults membership' {
        Get-NRRuleClass -Name 'NETDIS-X' -InSystemDefaults $true -Program 'System' -Package $null |
            Should-Be 'inbox'
    }
    It 'classifies capability by name suffix' {
        Get-NRRuleClass -Name 'Microsoft.Foo_abcS-1-5-18-Out-Allow-AllCapabilities' -InSystemDefaults $false -Program 'Any' -Package $null |
            Should-Be 'capability'
        Get-NRRuleClass -Name 'Microsoft.Foo-In-Allow-ServerCapability' -InSystemDefaults $false -Program 'Any' -Package $null |
            Should-Be 'capability'
    }
    It 'classifies HNS by name prefix' {
        Get-NRRuleClass -Name 'HNS Container Networking - DNS (UDP-In) - X - 0' -InSystemDefaults $false -Program 'Any' -Package $null |
            Should-Be 'hns'
    }
    It 'classifies GUID with package' {
        Get-NRRuleClass -Name '{F1E06B95-E024-48AB-9CB0-66329FABF2A1}' -InSystemDefaults $false -Program 'Any' -Package 'S-1-15-2-1' |
            Should-Be 'guid-package'
    }
    It 'classifies GUID with absolute program path' {
        Get-NRRuleClass -Name '{F1E06B95-E024-48AB-9CB0-66329FABF2A1}' -InSystemDefaults $false -Program 'C:\Foo\bar.exe' -Package $null |
            Should-Be 'guid-program'
    }
    It 'falls back to residual' {
        Get-NRRuleClass -Name '{9A929799-3A3C-4AAF-9CA0-93DD6A1AD353}' -InSystemDefaults $false -Program 'Any' -Package $null |
            Should-Be 'residual'
        Get-NRRuleClass -Name 'SomePlainName' -InSystemDefaults $false -Program 'Any' -Package $null |
            Should-Be 'residual'
        Get-NRRuleClass -Name 'SomePlainName' -InSystemDefaults $false -Program 'C:\Foo\bar.exe' -Package 'S-1-15-2-1' |
            Should-Be 'residual'
    }
}

Describe 'Get-NRClassAnomaly' {
    It 'flags capability anomalies' {
        $rule = @{ program = 'C:\evil.exe'; action = 'Block'; localPort = '4444'
            owner = 'S-1-5-19'; packageFamily = '' }
        Get-NRClassAnomaly -Class 'capability' -Rule $rule |
            Should-BeCollection @('absolute-program', 'block-action', 'specific-port',
                'unexpected-owner', 'missing-package-family')
    }
    It 'passes a normal capability rule' {
        foreach ($owner in 'S-1-5-18', 'S-1-5-21-1-2-3-1001',
            'S-1-12-1-1-2-3-4') {
            $rule = @{ program = 'Any'; action = 'Allow'; localPort = 'Any'
                owner = $owner; packageFamily = 'Microsoft.Foo_abcdefghijklm' }
            @(Get-NRClassAnomaly -Class 'capability' -Rule $rule).Count |
                Should-Be 0
        }
        foreach ($owner in '', 'S-1-1-0', 'S-1-5-19', 'S-1-15-2-1', 'not-a-sid') {
            $rule = @{ program = 'Any'; action = 'Allow'; localPort = 'Any'
                owner = $owner; packageFamily = 'Microsoft.Foo_abcdefghijklm' }
            Get-NRClassAnomaly -Class 'capability' -Rule $rule |
                Should-BeCollection @('unexpected-owner')
        }
    }
    It 'flags guid-package with a program' {
        Get-NRClassAnomaly -Class 'guid-package' -Rule @{ program = 'C:\x.exe' } |
            Should-BeCollection @('program-not-any')
        @(Get-NRClassAnomaly -Class 'guid-package' -Rule @{ program = 'Any' }).Count |
            Should-Be 0
    }
    It 'flags HNS scoped by neither interface, program, nor service' {
        Get-NRClassAnomaly -Class 'hns' -Rule @{
            interfaceAlias = 'Any'; program = 'Any'; service = 'Any'
        } | Should-BeCollection @('no-interface')
    }
    It 'passes HNS scoped by program and service like the ICS DNS rules' {
        @(Get-NRClassAnomaly -Class 'hns' -Rule @{
            interfaceAlias = 'Any'
            program        = 'C:\Windows\System32\svchost.exe'
            service        = 'sharedaccess'
        }).Count | Should-Be 0
    }
    It 'passes HNS scoped by any one of interface, program, or service' {
        @(Get-NRClassAnomaly -Class 'hns' -Rule @{
            interfaceAlias = 'vEthernet (WSL)'; program = 'Any'; service = 'Any'
        }).Count | Should-Be 0
        @(Get-NRClassAnomaly -Class 'hns' -Rule @{
            interfaceAlias = 'Any'; program = 'C:\Windows\System32\svchost.exe'; service = 'Any'
        }).Count | Should-Be 0
        @(Get-NRClassAnomaly -Class 'hns' -Rule @{
            interfaceAlias = 'Any'; program = 'Any'; service = 'sharedaccess'
        }).Count | Should-Be 0
    }
    It 'returns no anomalies for other classes' {
        @(Get-NRClassAnomaly -Class 'inbox' -Rule @{}).Count | Should-Be 0
    }
}

Describe 'Get-NRSeverity' {
    It 'is silent when declared' {
        $rule = @{ direction = 'Inbound'; action = 'Allow'; enabled = $true; program = 'Any'; localPort = '32683' }
        Get-NRSeverity -Rule $rule -Disposition 'report' -Declared $true -IsNew $true |
            Should-Be 'none'
    }
    It 'summarizes ignored rules' {
        $rule = @{ direction = 'Inbound'; action = 'Allow'; enabled = $true; program = 'Any'; localPort = 'Any' }
        Get-NRSeverity -Rule $rule -Disposition 'ignore' -Declared $false -IsNew $true |
            Should-Be 'summary'
    }
    It 'flags new inbound allow' {
        $rule = @{ direction = 'Inbound'; action = 'Allow'; enabled = $true; program = 'C:\x.exe'; localPort = 'Any' }
        Get-NRSeverity -Rule $rule -Disposition 'report' -Declared $false -IsNew $true |
            Should-Be 'attention'
    }
    It 'flags any-program specific-port inbound' {
        $rule = @{ direction = 'Inbound'; action = 'Allow'; enabled = $true; program = 'Any'; localPort = '32683' }
        Get-NRSeverity -Rule $rule -Disposition 'report' -Declared $false -IsNew $false |
            Should-Be 'attention'
    }
    It 'does not flag disabled or Block any-program inbound' {
        foreach ($override in @(@{ enabled = $false; action = 'Allow' },
                @{ enabled = $true; action = 'Block' })) {
            $rule = @{ direction = 'Inbound'; program = 'Any'; localPort = '32683' } + $override
            Get-NRSeverity -Rule $rule -Disposition 'report' -Declared $false -IsNew $true |
                Should-Be 'summary'
        }
    }
    It 'does not flag inbound any-program any-port when not new' {
        $rule = @{ direction = 'Inbound'; action = 'Allow'; enabled = $true; program = 'Any'; localPort = 'Any' }
        Get-NRSeverity -Rule $rule -Disposition 'report' -Declared $false -IsNew $false |
            Should-Be 'summary'
    }
    It 'does not flag outbound any-program specific-port' {
        $rule = @{ direction = 'Outbound'; action = 'Allow'; enabled = $true; program = 'Any'; localPort = '32683' }
        Get-NRSeverity -Rule $rule -Disposition 'report' -Declared $false -IsNew $false |
            Should-Be 'summary'
    }
    It 'summarizes the rest' {
        $rule = @{ direction = 'Outbound'; action = 'Allow'; enabled = $true; program = 'Any'; localPort = 'Any' }
        Get-NRSeverity -Rule $rule -Disposition 'report' -Declared $false -IsNew $true |
            Should-Be 'summary'
    }
}
