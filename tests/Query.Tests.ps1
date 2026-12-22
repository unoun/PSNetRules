Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"

        function New-Rule {
            param([hashtable] $Override = @{})
            $rule = @{
                name = 'Rule1'; displayName = 'Rule One'; group = 'Group1'
                class = 'residual'; templateKey = 'residual|Inbound|rule1'
                direction = 'Inbound'; action = 'Allow'; protocol = 'TCP'
                profile = @('Any'); enabled = $true; inSystemDefaults = $false
                hasPackage = $false; program = 'C:\Dropbox\dropbox.exe'; owner = ''
                localPort = 'Any'; interfaceAlias = 'Any'; service = 'Any'
                disposition = 'report'; policyId = 'residual'; anomalies = @()
                deviation = $null; fields = [ordered]@{ Name = 'Rule1' }
            }
            foreach ($key in $Override.Keys) { $rule[$key] = $Override[$key] }
            $rule
        }
        $script:policies = Merge-NRPolicy -UserPolicy @{ classDefinitions = @(); dispositionOverrides = @() } -DefaultPolicy (Get-NRDefaultPolicy)
        $script:declaration = [pscustomobject]@{ Deviations = @(); Accepted = @() }
    }

    Describe 'ConvertFrom-NRSearchText' {
        It 'parses equality, regex, and boolean conditions' {
            $match = ConvertFrom-NRSearchText -Text 'direction=Inbound,program~Dropbox,enabled=true,packageFamilyName~Contoso,groupPackageName~App,hasGroupPackageName=true'
            $match.direction | Should-Be 'Inbound'
            $match.programRegex | Should-Be 'Dropbox'
            $match.enabled | Should-BeTrue
            $match.packageFamilyNameRegex | Should-Be 'Contoso'
            $match.groupPackageNameRegex | Should-Be 'App'
            $match.hasGroupPackageName | Should-BeTrue
        }
        It 'parses empty text as match-all' {
            (ConvertFrom-NRSearchText -Text '').Count | Should-Be 0
            (ConvertFrom-NRSearchText -Text '  ').Count | Should-Be 0
        }
        It 'rejects malformed conditions' {
            { ConvertFrom-NRSearchText -Text 'direction' } | Should-Throw
            { ConvertFrom-NRSearchText -Text 'direction~Inbound' } | Should-Throw
            { ConvertFrom-NRSearchText -Text 'enabled=yes' } | Should-Throw
            { ConvertFrom-NRSearchText -Text 'nosuchfield=x' } | Should-Throw
            { ConvertFrom-NRSearchText -Text 'name~([' } | Should-Throw
        }
    }

    Describe 'Search-NRRule' {
        It 'filters by predicate' {
            $snapshot = @{ rules = @(
                    (New-Rule)
                    (New-Rule @{ name = 'Rule2'; direction = 'Outbound'
                        program = 'C:\Other\app.exe'
                    })
                )
            }
            @(Search-NRRule -Snapshot $snapshot -Match 'direction=Inbound').Count |
                Should-Be 1
            @(Search-NRRule -Snapshot $snapshot -Match 'program~Dropbox').Count |
                Should-Be 1
            @(Search-NRRule -Snapshot $snapshot -Match '').Count | Should-Be 2
            @(Search-NRRule -Snapshot $snapshot -Match 'enabled=false').Count |
                Should-Be 0
        }
    }

    Describe 'Get-NRExplain' {
        It 'explains a captured rule' {
            $rule = New-Rule @{ name = 'App-Out-Allow-AllCapabilities'
                class = 'capability'; program = 'C:\evil.exe'; localPort = '4444'
                owner = 'S-1-5-18'; packageFamilyName = 'Contoso.App_abcdefghijklm'
                hasPackageFamilyName = $true
            }
            $snapshot = @{ rules = @($rule); capturedAt = '2026-12-19T12:00:00+09:00' }
            $summary = [pscustomobject]@{ Templates = @{
                    $rule.templateKey = [pscustomobject]@{
                        Key = $rule.templateKey; FirstSeen = '2026-12-01'; LastSeen = '2026-12-19'
                    }
                }
            }
            $result = Get-NRExplain -Snapshot $snapshot -Policy $script:policies `
                -Declaration $script:declaration -RecordSummary $summary `
                -Name 'App-Out-Allow-AllCapabilities'
            $result.Found | Should-BeTrue
            $result.CapturedAt | Should-Be '2026-12-19T12:00:00+09:00'
            $result.Disposition.Disposition | Should-Be 'ignore'
            $result.Disposition.PolicyId | Should-Be 'capability'
            $result.Anomalies | Should-BeCollection @('absolute-program', 'specific-port')
            $result.FirstSeen | Should-Be '2026-12-01'
            $result.LastSeen | Should-Be '2026-12-19'
        }
        It 'answers from declarations and records when absent' {
            $declaration = [pscustomobject]@{
                Deviations = @([ordered]@{ policy = 'inbox'; name = 'Gone'; enabled = $true })
                Accepted   = @()
            }
            $result = Get-NRExplain -Snapshot @{ rules = @(); capturedAt = '2026-12-19T12:00:00+09:00' } -Policy $script:policies `
                -Declaration $declaration -RecordSummary $null -Name 'Gone'
            $result.Found | Should-BeFalse
            $result.CapturedAt | Should-Be '2026-12-19T12:00:00+09:00'
            $result.DeclaredDeviation.Count | Should-Be 1
        }
    }

    Describe 'Test-NRConfiguration' {
        It 'accepts defaults with empty declarations' {
            $result = Test-NRConfiguration -Policy $script:policies `
                -DefaultPolicy (Get-NRDefaultPolicy) -Declaration $script:declaration
            $result.Valid | Should-BeTrue
            $result.Errors.Count | Should-Be 0
            $result.Warnings.Count | Should-Be 0
        }
        It 'reports declaration errors' {
            $declaration = [pscustomobject]@{
                Deviations = @(
                    [ordered]@{ policy = 'nosuch'; name = 'A'; enabled = $true }
                    [ordered]@{ policy = 'inbox'; name = 'B' }
                    [ordered]@{ policy = 'inbox'; enabled = $true }
                )
                Accepted   = @([ordered]@{ note = 'x' })
            }
            $result = Test-NRConfiguration -Policy $script:policies `
                -Declaration $declaration
            $result.Valid | Should-BeFalse
            $result.Errors.Count | Should-Be 6
        }
        It 'warns about unreachable policies' {
            $policies = @{ classDefinitions = @(); dispositionOverrides = @(
                    @{ id = 'all'; match = @{}; disposition = 'ignore'; baseline = $null }
                    @{ id = 'later'; match = @{ direction = 'Inbound' }
                        disposition = 'report'; baseline = $null
                    })
            }
            $result = Test-NRConfiguration -Policy $policies `
                -Declaration $script:declaration
            $result.Warnings.Count | Should-Be 1
            $result.Warnings[0] | Should-MatchString 'later'
        }
    }

    Describe 'Get-NRPolicyChange' {
        It 'lists disposition changes only' {
            $snapshot = @{ rules = @(
                    (New-Rule)
                    (New-Rule @{ name = 'App-Out-Allow-AllCapabilities'
                        class = 'capability'; disposition = 'ignore'
                        policyId = 'capability'; hasPackageFamilyName = $true
                    })
                )
            }
            $changed = @(Get-NRPolicyChange -Snapshot $snapshot -Policy $script:policies)
            $changed.Count | Should-Be 0
            $strict = @{ classDefinitions = @(@{ id = 'residual'; class = 'residual'; match = @{}; disposition = 'report'; baseline = $null }); dispositionOverrides = @(@{ id = 'all'; match = @{}; disposition = 'report'; baseline = $null }) }
            $changed = @(Get-NRPolicyChange -Snapshot $snapshot -Policy $strict)
            $changed.Count | Should-Be 2
            $changed[1].FromDisposition | Should-Be 'ignore'
            $changed[1].ToDisposition | Should-Be 'report'
            $changed[1].ToPolicy | Should-Be 'all'
        }
    }

    Describe 'Query boundaries' {
        It 'names the regex restriction and joins multiple errors' {
            $message = try { ConvertFrom-NRSearchText -Text 'direction~Inbound' }
            catch { $_.Exception.Message }
            $message | Should-MatchString 'does not support'
            $message = try { ConvertFrom-NRSearchText -Text 'name~([,group~([' }
            catch { $_.Exception.Message }
            $message | Should-MatchString ';'
        }
        It 'explain picks the first of duplicate names' {
            $snapshot = @{ rules = @(
                    (New-Rule @{ program = 'C:\First\app.exe' })
                    (New-Rule @{ program = 'C:\Second\app.exe' })
                )
            }
            $result = Get-NRExplain -Snapshot $snapshot -Policy $script:policies `
                -Declaration $script:declaration -RecordSummary $null -Name 'Rule1'
            $result.Rule.program | Should-Be 'C:\First\app.exe'
            $result.FirstSeen | Should-BeNull
        }
        It 'explain absent rule searches record templates' {
            $summary = [pscustomobject]@{ Templates = @{
                    'inbox|inbound|gone' = [pscustomobject]@{
                        Key = 'inbox|inbound|gone'; FirstSeen = 'a'; LastSeen = 'b'
                    }
                }
            }
            $result = Get-NRExplain -Snapshot @{ rules = @() } -Policy $script:policies `
                -Declaration $script:declaration -RecordSummary $summary -Name 'Gone'
            $result.RecordTemplates.Count | Should-Be 1
        }
        It 'accepts well-formed declarations' {
            $declaration = [pscustomobject]@{
                Deviations = @([ordered]@{ policy = 'inbox'; name = 'A'; enabled = $true })
                Accepted   = @([ordered]@{ templateKey = 't1'; signal = 'service-missing' })
            }
            $result = Test-NRConfiguration -Policy $script:policies `
                -Declaration $declaration
            $result.Valid | Should-BeTrue
            $result.Errors.Count | Should-Be 0
        }
    }
}
