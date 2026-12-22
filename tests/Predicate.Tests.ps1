Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"
        $script:rule = @{
            name = 'Microsoft.Foo-Out-Allow-AllCapabilities'; group = 'Foo Group'
            owner = 'S-1-5-18'; program = 'Any'; displayName = 'Foo'
            packageFamilyName = 'Microsoft.Foo_abcdefghijklm'; groupPackageName = 'Microsoft.Foo'
            hasGroupPackageName = $true
            inSystemDefaults = $false; hasPackage = $true; enabled = $true
            hasPackageFamilyName = $true; localPort = 'Any'
            interfaceAlias = 'Wi-Fi'; service = 'Any'
            direction = 'Outbound'; action = 'Allow'; class = 'capability'
            protocol = 'Any'; profile = 'Any'
        }
    }

    Describe 'Test-NRPredicateSpec' {
        It 'accepts known fields' {
            @(Test-NRPredicateSpec -Match @{ nameRegex = 'Foo'; direction = 'Outbound' }).Count |
                Should-Be 0
        }
        It 'reports unknown fields' {
            Test-NRPredicateSpec -Match @{ nonsense = 1 } |
                Should-BeCollection @("unknown predicate field 'nonsense'")
        }
        It 'does not compile non-regex condition values' {
            @(Test-NRPredicateSpec -Match @{ direction = '([' }).Count | Should-Be 0
        }
        It 'validates negation' {
            @(Test-NRPredicateSpec -Match @{ not = @{ action = 'Block' } }).Count |
                Should-Be 0
            Test-NRPredicateSpec -Match @{ not = 'Block' } |
                Should-BeCollection @("'not' needs a nested match object")
            Test-NRPredicateSpec -Match @{ not = @{ nonsense = 1 } } |
                Should-BeCollection @("unknown predicate field 'nonsense'")
            Test-NRPredicateSpec -Match @{ not = @{ nameRegex = '([' } } |
                Should-BeLikeString "*invalid regular expression for 'nameRegex'*"
        }
        It 'reports invalid regular expressions' {
            $errors = @(Test-NRPredicateSpec -Match @{ nameRegex = '([' })
            $errors.Count | Should-Be 1
            $errors[0] | Should-BeLikeString "*invalid regular expression for 'nameRegex'*"
        }
    }

    Describe 'Test-NRPredicate' {
        It 'matches regex conditions case-insensitively' {
            Test-NRPredicate -Rule $script:rule -Match @{ nameRegex = 'microsoft\.foo' } |
                Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ nameRegex = 'Bar' } | Should-BeFalse
            Test-NRPredicate -Rule $script:rule -Match @{ groupRegex = 'Foo' } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ ownerRegex = 'S-1-5' } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ programRegex = '^Any$' } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ displayNameRegex = '^Foo$' } |
                Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ packageFamilyNameRegex = 'microsoft\.foo' } |
                Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ packageFamilyNameRegex = 'Bar' } |
                Should-BeFalse
            Test-NRPredicate -Rule $script:rule -Match @{ groupPackageNameRegex = '^Microsoft\.Foo$' } |
                Should-BeTrue
        }
        It 'matches boolean conditions' {
            Test-NRPredicate -Rule $script:rule -Match @{ inSystemDefaults = $false } |
                Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ inSystemDefaults = $true } |
                Should-BeFalse
            Test-NRPredicate -Rule $script:rule -Match @{ hasPackage = $true } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ hasPackageFamilyName = $true } |
                Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ hasPackageFamilyName = $false } |
                Should-BeFalse
            Test-NRPredicate -Rule $script:rule -Match @{ hasGroupPackageName = $true } |
                Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ enabled = $true } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ enabled = $false } | Should-BeFalse
        }
        It 'matches equality conditions' {
            Test-NRPredicate -Rule $script:rule -Match @{ direction = 'Outbound' } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ direction = 'Inbound' } | Should-BeFalse
            Test-NRPredicate -Rule $script:rule -Match @{ action = 'Allow' } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ class = 'capability' } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ protocol = 'Any' } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ profile = 'Any' } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ localPort = 'Any' } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ localPort = '443' } | Should-BeFalse
            Test-NRPredicate -Rule $script:rule -Match @{ localPortRegex = '^(?!Any$).+$' } |
                Should-BeFalse
            Test-NRPredicate -Rule $script:rule -Match @{ interfaceAlias = 'Wi-Fi' } |
                Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ service = 'Any' } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ service = 'TermService' } |
                Should-BeFalse
        }
        It 'negates a nested match' {
            Test-NRPredicate -Rule $script:rule -Match @{ not = @{ action = 'Block' } } |
                Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{ not = @{ action = 'Allow' } } |
                Should-BeFalse
            Test-NRPredicate -Rule $script:rule -Match @{
                direction = 'Outbound'; not = @{ action = 'Block' }
            } | Should-BeTrue
            Test-NRPredicate -Rule $script:rule -Match @{
                direction = 'Outbound'; not = @{ action = 'Allow'; enabled = $true }
            } | Should-BeFalse
            Test-NRPredicate -Rule $script:rule -Match @{
                not = @{ not = @{ action = 'Allow' } }
            } | Should-BeTrue
        }
        It 'combines conditions with AND' {
            $match = @{ nameRegex = 'Foo'; direction = 'Outbound' }
            Test-NRPredicate -Rule $script:rule -Match $match | Should-BeTrue
            $match = @{ nameRegex = 'Foo'; direction = 'Inbound' }
            Test-NRPredicate -Rule $script:rule -Match $match | Should-BeFalse
        }
        It 'matches everything with an empty predicate' {
            Test-NRPredicate -Rule $script:rule -Match @{} | Should-BeTrue
        }
        It 'treats missing rule keys as null' {
            Test-NRPredicate -Rule @{} -Match @{ enabled = $false } | Should-BeTrue
            Test-NRPredicate -Rule @{} -Match @{ nameRegex = 'Foo' } | Should-BeFalse
        }
    }

    Describe 'Get-NRConditionResult' {
        It 'reports per-condition verdicts' {
            $results = @(Get-NRConditionResult -Rule $script:rule -Match @{
                    nameRegex = 'Foo'; direction = 'Inbound'
                })
            $results.Count | Should-Be 2
            $byField = @{}
            foreach ($result in $results) { $byField[$result.Field] = $result }
            $byField['nameRegex'].Matched | Should-BeTrue
            $byField['nameRegex'].Expected | Should-Be 'Foo'
            $byField['direction'].Matched | Should-BeFalse
            $byField['direction'].Actual | Should-Be 'Outbound'
        }
    }

    Describe 'Get-NRConditionResult negation' {
        It 'reports the negation verdict' {
            $results = @(Get-NRConditionResult -Rule $script:rule -Match @{
                    not = @{ action = 'Block' }
                })
            $results.Count | Should-Be 1
            $results[0].Field | Should-Be 'not'
            $results[0].Actual | Should-BeFalse
            $results[0].Matched | Should-BeTrue
            $results[0].Expected['action'] | Should-Be 'Block'
        }
    }
}
