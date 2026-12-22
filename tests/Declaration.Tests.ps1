Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"

        function New-ProfileEntry {
            param([string] $Name = 'Public', [string] $Inbound = 'Block')
            $source = [pscustomobject]@{
                Name = $Name; Enabled = 'True'; DefaultInboundAction = $Inbound
                DefaultOutboundAction = 'Allow'; LogMaxSizeKilobytes = 4096
                DisabledInterfaceAliases = @('NotConfigured')
            }
            ConvertTo-NRDeclaredSetEntry -Kind profile -Source $source
        }
        function New-NrptEntry {
            param([string[]] $Namespace = @('.example.invalid'))
            $source = [pscustomobject]@{
                Name = '{GUID}'; Namespace = $Namespace
                NameServers = @('0.0.0.0'); DisplayName = 'Block example.invalid'
                Comment = 'c'; DirectAccessEnabled = $false
            }
            ConvertTo-NRDeclaredSetEntry -Kind nrpt -Source $source
        }
        function New-Snapshot {
            param([hashtable] $Override = @{})
            $snapshot = @{
                capturedAt = '2026-12-19T12:00:00+09:00'; fullCheck = $true
                classCounts = [ordered]@{}; rules = @(); nrpt = @()
                packages = @(); profiles = @(); activeProfiles = @()
                dynamicKeywords = @(); externalRules = @()
                previousExternalKeys = $null; summaryClasses = @()
                previousClassCounts = $null; previousBaselineHash = $null
                baselineHash = 'base'
            }
            foreach ($key in $Override.Keys) { $snapshot[$key] = $Override[$key] }
            $snapshot
        }
        $script:emptyDeclaration = [pscustomobject]@{
            Deviations = @(); Accepted = @(); Profiles = @(); Nrpt = @()
            DynamicKeywords = @()
        }
    }

    Describe 'declared-set entry conversion' {
        It 'holds every profile field with normalized empties' {
            $entry = New-ProfileEntry
            $entry.Keys.Count | Should-Be 18
            $entry.enabled | Should-BeTrue
            $entry.logMaxSizeKilobytes | Should-Be 4096
            $entry.allowUserApps | Should-Be ''
            $entry.disabledInterfaceAliases | Should-BeCollection @('NotConfigured')
        }
        It 'holds every NRPT field and maps legacy source names' {
            $entry = New-NrptEntry
            $entry.Keys.Count | Should-Be 17
            $entry.id | Should-Be '{GUID}'
            $entry.daEnable | Should-BeFalse
            $entry.daNameServers.Count | Should-Be 0
            $entry.ipsecTrustAuthority | Should-Be ''
        }
        It 'identifies NRPT by normalized namespace set, not GUID' {
            $a = New-NrptEntry -Namespace @('.B.example', '.a.example')
            $b = New-NrptEntry -Namespace @('.A.example', '.b.example')
            Get-NRDeclarationIdentity -Kind nrpt -Entry $a |
                Should-Be (Get-NRDeclarationIdentity -Kind nrpt -Entry $b)
        }
    }

    Describe 'report declared-set items' {
        It 'flags undeclared profile and NRPT with declare-ready snippets' {
            $snapshot = New-Snapshot @{
                profiles = @(New-ProfileEntry); nrpt = @(New-NrptEntry)
            }
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:emptyDeclaration -RecordSummary $null
            @($report.Attention.Kind) |
                Should-BeCollection @('undeclared-profile', 'undeclared-nrpt')
            $report.Attention[0].Declaration.kind | Should-Be 'profile'
            $report.Attention[0].Declaration.defaultInboundAction | Should-Be 'Block'
            $report.Attention[1].Declaration.namespace |
                Should-BeCollection @('.example.invalid')
            Format-NRReport -Report $report | Should-MatchString 'Declare: \{"kind":"nrpt"'
        }
        It 'is silent once declared, and flags mismatch with a command' {
            $profile = New-ProfileEntry
            $declaration = [pscustomobject]@{
                Deviations = @(); Accepted = @(); Nrpt = @()
                DynamicKeywords = @()
                Profiles        = @(Get-NRDeclarationSnippet -Kind profile -Entry $profile)
            }
            $snapshot = New-Snapshot @{ profiles = @($profile) }
            (Get-NRReport -Snapshot $snapshot -Declaration $declaration `
                -RecordSummary $null).Attention.Count | Should-Be 0
            $changed = New-ProfileEntry -Inbound 'Allow'
            $report = Get-NRReport -Snapshot (New-Snapshot @{ profiles = @($changed) }) `
                -Declaration $declaration -RecordSummary $null
            $report.Attention[0].Kind | Should-Be 'profile-mismatch'
            $report.Attention[0].Command |
                Should-MatchString 'Set-NetFirewallProfile -Name Public -DefaultInboundAction'
        }
        It 'flags duplicate NRPT namespace sets and missing declared NRPT' {
            $snapshot = New-Snapshot @{
                nrpt = @((New-NrptEntry), (New-NrptEntry))
            }
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:emptyDeclaration -RecordSummary $null
            @($report.Attention.Kind) -contains 'duplicate-nrpt' | Should-BeTrue
            $declaration = [pscustomobject]@{
                Deviations = @(); Accepted = @(); Profiles = @()
                DynamicKeywords = @()
                Nrpt            = @(Get-NRDeclarationSnippet -Kind nrpt -Entry (New-NrptEntry))
            }
            $missing = Get-NRReport -Snapshot (New-Snapshot) `
                -Declaration $declaration -RecordSummary $null
            $missing.Attention[0].Kind | Should-Be 'declared-nrpt-missing'
            $missing.Attention[0].Command |
                Should-MatchString 'Add-DnsClientNrptRule'
        }
        It 'puts undeclared dynamic keywords and profile ActiveStore diff in summary' {
            $profile = New-ProfileEntry
            $active = New-ProfileEntry -Inbound 'Allow'
            $dynamic = ConvertTo-NRDeclaredSetEntry -Kind dynamicKeyword -Source (
                [pscustomobject]@{ Id = '{DK}'; Keyword = 'kw'
                    Addresses = @('192.0.2.1'); AutoResolve = $false
                })
            $declaration = [pscustomobject]@{
                Deviations = @(); Accepted = @(); Nrpt = @()
                DynamicKeywords = @()
                Profiles        = @(Get-NRDeclarationSnippet -Kind profile -Entry $profile)
            }
            $snapshot = New-Snapshot @{
                profiles = @($profile); activeProfiles = @($active)
                dynamicKeywords = @($dynamic)
            }
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $declaration -RecordSummary $null
            $report.Attention.Count | Should-Be 0
            $report.Summary.dynamicUndeclared[0].Keyword | Should-Be 'kw'
            $report.Summary.profileActiveDiff[0].Name | Should-Be 'Public'
            $report.Summary.profileActiveDiff[0].Fields.Count | Should-Be 1
            $report.Summary.profileActiveDiff[0].Fields[0].Field |
                Should-Be 'defaultInboundAction'
            $report.Summary.profileActiveDiff[0].Fields[0].Persistent |
                Should-Be 'Block'
            $report.Summary.profileActiveDiff[0].Fields[0].Active |
                Should-Be 'Allow'
            Format-NRReport -Report $report |
                Should-MatchString '未宣言のDynamic Keyword: kw'
        }
    }

    Describe 'declare merge' {
        BeforeEach {
            $script:path = Join-Path $TestDrive 'declarations.json'
            '{"deviations":[],"accepted":[]}' | Set-Content $script:path
        }
        It 'adds, then reports unchanged, then replaces with diff' {
            $input = '{"kind":"nrpt","namespace":[".example.invalid"],"nameServers":["0.0.0.0"]}'
            Invoke-NRDeclare -Path $script:path -InputText $input -PolicyId @('inbox') |
                Should-MatchString "Added nrpt declaration '.example.invalid'"
            Invoke-NRDeclare -Path $script:path -InputText $input -PolicyId @('inbox') |
                Should-MatchString 'Unchanged nrpt'
            $changed = '{"kind":"nrpt","namespace":[".example.invalid"],"nameServers":["127.0.0.1"]}'
            Invoke-NRDeclare -Path $script:path -InputText $changed -PolicyId @('inbox') |
                Should-MatchString 'Replaced nrpt.*nameServers'
            (Read-NRDeclarationFile -Path $script:path).Nrpt[0]['nameServers'] |
                Should-BeCollection @('127.0.0.1')
        }
        It 'accepts an array and WhatIf writes nothing' {
            $input = '[{"kind":"accepted","templateKey":"k","signal":"service-missing"},' +
            '{"kind":"profile","name":"Public","enabled":true}]'
            Invoke-NRDeclare -Path $script:path -InputText $input `
                -PolicyId @('inbox') -WhatIf | Should-MatchString 'Added accepted'
            (Read-NRDeclarationFile -Path $script:path).Accepted.Count | Should-Be 0
            $null = Invoke-NRDeclare -Path $script:path -InputText $input -PolicyId @('inbox')
            (Read-NRDeclarationFile -Path $script:path).Profiles.Count | Should-Be 1
        }
        It 'keeps different accepted signals for one template separate' {
            $input = '[{"kind":"accepted","templateKey":"k","signal":"service-missing"},' +
            '{"kind":"accepted","templateKey":"k","signal":"program-missing"}]'
            $output = Invoke-NRDeclare -Path $script:path -InputText $input `
                -PolicyId @('inbox')
            @($output -split "`n" | Where-Object { $_ -match 'Added accepted' }).Count |
                Should-Be 2
            (Read-NRDeclarationFile -Path $script:path).Accepted.Count | Should-Be 2
            Invoke-NRDeclare -Path $script:path -InputText $input `
                -PolicyId @('inbox') | Should-MatchString 'Unchanged accepted'
            { Invoke-NRDeclare -Path $script:path `
                    -InputText '{"kind":"accepted","templateKey":"k"}' `
                    -PolicyId @('inbox') } | Should-Throw '*has no signal*'
            { Invoke-NRDeclare -Path $script:path `
                    -InputText '{"kind":"accepted","templateKey":"k","signal":"nope"}' `
                    -PolicyId @('inbox') } | Should-Throw '*unknown signal*'
            '{"deviations":[],"accepted":[{"templateKey":"old"}]}' |
                Set-Content $script:path
            { Invoke-NRDeclare -Path $script:path `
                    -InputText '{"kind":"accepted","templateKey":"k","signal":"service-missing"}' `
                    -PolicyId @('inbox') } | Should-Throw '*has no signal*;*without identity*'
            '{"deviations":[],"accepted":[{"templateKey":"old","signal":"service-missing"},' +
            '{"templateKey":"old","signal":"service-missing"}]}' |
                Set-Content $script:path
            { Invoke-NRDeclare -Path $script:path `
                    -InputText '{"kind":"accepted","templateKey":"k","signal":"service-missing"}' `
                    -PolicyId @('inbox') } | Should-Throw '*duplicate accepted*'
        }
        It 'rejects broken input without writing' {
            { Invoke-NRDeclare -Path $script:path -InputText '{"kind":"nope"}' `
                    -PolicyId @('inbox') } | Should-Throw
            { Invoke-NRDeclare -Path $script:path `
                    -InputText '{"kind":"nrpt","bogus":1}' -PolicyId @('inbox') } |
                Should-Throw
            { Invoke-NRDeclare -Path $script:path -InputText '' -PolicyId @('inbox') } |
                Should-Throw
            { Invoke-NRDeclare -Path $script:path `
                    -InputText '{"kind":"profile","name":"Sideways"}' `
                    -PolicyId @('inbox') } | Should-Throw
            (Read-NRDeclarationFile -Path $script:path).Nrpt.Count | Should-Be 0
        }
        It 'validates duplicate identities in the file' {
            $declaration = [pscustomobject]@{
                Deviations = @(); Accepted = @(); Profiles = @()
                DynamicKeywords = @()
                Nrpt            = @(
                    [ordered]@{ kind = 'nrpt'; namespace = @('.a') }
                    [ordered]@{ kind = 'nrpt'; namespace = @('.A') }
                )
            }
            @(Get-NRDeclarationError -Declaration $declaration -PolicyId @('inbox')) |
                Should-MatchString 'duplicate nrpt'
        }
    }

    Describe 'report output to declare' {
        BeforeEach {
            $script:path = Join-Path $TestDrive 'declarations.json'
            '{"deviations":[],"accepted":[]}' | Set-Content $script:path
        }
        It 'imports Attention declarations from report JSON end to end' {
            $dynamic = ConvertTo-NRDeclaredSetEntry -Kind dynamicKeyword -Source (
                [pscustomobject]@{ Id = '{DK}'; Keyword = 'kw'
                    Addresses = @('192.0.2.1'); AutoResolve = $false
                })
            $snapshot = New-Snapshot @{
                profiles = @(New-ProfileEntry); nrpt = @(New-NrptEntry)
                dynamicKeywords = @($dynamic)
            }
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:emptyDeclaration -RecordSummary $null
            $report.ExitCode | Should-Be 1
            $reportJson = $report | ConvertTo-Json -Depth 8
            Invoke-NRDeclare -Path $script:path -InputText $reportJson `
                -PolicyId @('inbox') -WhatIf |
                Should-MatchString 'Added profile'
            (Read-NRDeclarationFile -Path $script:path).Profiles.Count |
                Should-Be 0
            $output = Invoke-NRDeclare -Path $script:path `
                -InputText $reportJson -PolicyId @('inbox')
            $output | Should-MatchString 'Added profile'
            $output | Should-MatchString "Added nrpt declaration '.example.invalid'"
            $declared = Read-NRDeclarationFile -Path $script:path
            $declared.Profiles[0]['name'] | Should-Be 'Public'
            $declared.Nrpt[0]['namespace'] | Should-BeCollection @('.example.invalid')
            # Summary.dynamicUndeclared is not an Attention item, so the
            # report form does not import it.
            $declared.DynamicKeywords.Count | Should-Be 0
            $after = Get-NRReport -Snapshot $snapshot `
                -Declaration $declared -RecordSummary $null
            $after.Attention.Count | Should-Be 0
            $after.ExitCode | Should-Be 0
        }
        It 'skips null and missing Declaration values in report form' {
            $input = '{"Attention":[{"Kind":"x"},' +
            '{"Kind":"y","Declaration":null},' +
            '{"Kind":"z","Declaration":' +
            '{"kind":"accepted","templateKey":"k","signal":"inbound-allow"}}],' +
            '"Summary":{},"ExitCode":1}'
            Invoke-NRDeclare -Path $script:path -InputText $input `
                -PolicyId @('inbox') | Should-MatchString 'Added accepted'
            (Read-NRDeclarationFile -Path $script:path).Accepted.Count |
                Should-Be 1
        }
        It 'rejects report form without any Declaration' {
            { Invoke-NRDeclare -Path $script:path `
                    -InputText '{"Attention":[],"Summary":{},"ExitCode":0}' `
                    -PolicyId @('inbox') } |
                Should-Throw '*no Declaration to import*'
            { Invoke-NRDeclare -Path $script:path `
                    -InputText '{"Attention":[{"Declaration":null}]}' `
                    -PolicyId @('inbox') } |
                Should-Throw '*no Declaration to import*'
            { Invoke-NRDeclare -Path $script:path `
                    -InputText '{"Attention":[{}]}' `
                    -PolicyId @('inbox') } |
                Should-Throw '*no Declaration to import*'
            { Invoke-NRDeclare -Path $script:path `
                    -InputText '{"Attention":["x"]}' `
                    -PolicyId @('inbox') } |
                Should-Throw '*no Declaration to import*'
            { Invoke-NRDeclare -Path $script:path `
                    -InputText '{"Attention":[1]}' `
                    -PolicyId @('inbox') } |
                Should-Throw '*no Declaration to import*'
            { Invoke-NRDeclare -Path $script:path -InputText 'null' `
                    -PolicyId @('inbox') } |
                Should-Throw '*Declaration needs a kind*'
            (Read-NRDeclarationFile -Path $script:path).Accepted.Count |
                Should-Be 0
        }
    }

    Describe 'declaration primitives' {
        It 'lists allowed fields per kind' {
            @(Get-NRAllowedField -Kind deviation) |
                Should-BeCollection @('kind', 'policy', 'name', 'enabled')
            @(Get-NRAllowedField -Kind accepted) |
                Should-BeCollection @('kind', 'templateKey', 'signal')
            @(Get-NRAllowedField -Kind profile) -contains 'logFileName' |
                Should-BeTrue
            @(Get-NRAllowedField -Kind nrpt) -contains 'namespace' | Should-BeTrue
            @(Get-NRAllowedField -Kind dynamicKeyword) -contains 'autoResolve' |
                Should-BeTrue
        }
        It 'normalizes field values by kind' {
            $profile = ConvertTo-NRDeclaredSetEntry -Kind profile -Source (
                [pscustomobject]@{ Name = 'Domain'; Enabled = $true })
            $profile.enabled | Should-BeTrue
            $profile.logMaxSizeKilobytes | Should-Be 0
            $profile.logFileName | Should-Be ''
            $nrpt = ConvertTo-NRDeclaredSetEntry -Kind nrpt -Source (
                [pscustomobject]@{ Name = '{G}'; Namespace = '.a'
                    DirectAccessEnabled = 'True'
                })
            $nrpt.daEnable | Should-BeTrue
            $nrpt.namespace | Should-BeCollection @('.a')
        }
        It 'identifies every kind and missing identity fields' {
            Get-NRDeclarationIdentity -Kind deviation `
                -Entry ([ordered]@{ name = 'Rule-A' }) | Should-Be 'rule-a'
            Get-NRDeclarationIdentity -Kind accepted `
                -Entry ([ordered]@{ templateKey = 'K'; signal = 'service-missing' }) |
                Should-Be "k / service-missing"
            Get-NRDeclarationIdentity -Kind accepted `
                -Entry ([ordered]@{ templateKey = 'K' }) | Should-Be ''
            Get-NRDeclarationIdentity -Kind accepted `
                -Entry ([ordered]@{ signal = 'service-missing' }) | Should-Be ''
            Get-NRDeclarationIdentity -Kind nrpt -Entry ([ordered]@{}) |
                Should-Be ''
            Get-NRDeclarationIdentity -Kind profile -Entry ([ordered]@{}) |
                Should-Be ''
        }
        It 'converts declaration entries with kind and typed fields' {
            $entry = ConvertTo-NRDeclarationEntry -InputObject (
                '{"kind":"deviation","policy":"inbox","name":"R","enabled":"True"}' |
                    ConvertFrom-Json -AsHashtable)
            $entry.enabled | Should-BeTrue
            $entry.kind | Should-Be 'deviation'
            { ConvertTo-NRDeclarationEntry -InputObject (
                    '{"name":"R"}' | ConvertFrom-Json -AsHashtable) } | Should-Throw
            $nrpt = ConvertTo-NRDeclarationEntry -InputObject (
                '{"kind":"nrpt","namespace":[".a"],"daEnable":true}' |
                    ConvertFrom-Json -AsHashtable)
            $nrpt.daEnable | Should-BeTrue
        }
        It 'reads sections with and without kind, and missing sections' {
            $path = Join-Path $TestDrive 'decl2.json'
            '{"profiles":[{"name":"Public","enabled":true}],"nrpt":[{"kind":"nrpt","namespace":[".a"]}]}' |
                Set-Content $path
            $read = Read-NRDeclarationFile -Path $path
            $read.Profiles[0]['name'] | Should-Be 'Public'
            $read.Nrpt[0]['namespace'] | Should-BeCollection @('.a')
            $read.Accepted.Count | Should-Be 0
            @(Get-NRDeclarationSection -Declaration ([pscustomobject]@{}) `
                    -Kind profile).Count | Should-Be 0
            $plain = [pscustomobject]@{
                Accepted = @([ordered]@{ templateKey = 'k'; signal = 'service-missing' })
            }
            @(Get-NRDeclarationSection -Declaration $plain -Kind accepted)[0]['signal'] |
                Should-Be 'service-missing'
        }
        It 'reports unknown fields, bad profiles, and deviation errors' {
            $declaration = [pscustomobject]@{
                Deviations = @(
                    [ordered]@{ kind = 'deviation'; name = 'A'; policy = 'nope' }
                    [ordered]@{ kind = 'deviation'; name = 'B'; bogus = 1 }
                )
                Accepted = @(); Nrpt = @(); DynamicKeywords = @()
                Profiles   = @([ordered]@{ kind = 'profile'; name = 'Sideways' })
            }
            $errors = @(Get-NRDeclarationError -Declaration $declaration `
                    -PolicyId @('inbox'))
            $errors -join "`n" | Should-MatchString 'unknown policy'
            $errors -join "`n" | Should-MatchString 'unknown field'
            $errors -join "`n" | Should-MatchString 'unknown profile'
            $errors -join "`n" | Should-MatchString 'no enabled value'
        }
        It 'diffs declared fields including arrays and missing actual fields' {
            $diff = @(Get-NRDeclarationDiff `
                    -Declared ([ordered]@{ kind = 'nrpt'; namespace = @('.b', '.a')
                        comment = 'x'; displayName = 'd'
                    }) `
                    -Actual ([ordered]@{ namespace = @('.a', '.b'); comment = $null }))
            $diff | Should-BeCollection @(
                'comment: declared=x actual=', 'displayName: declared=d actual=')
        }
        It 'renders realize commands for every kind' {
            $nrpt = [ordered]@{ kind = 'nrpt'; namespace = @('.a', '.b')
                nameServers = @('0.0.0.0'); displayName = 'Block'
                comment = 'c'; daEnable = $true
            }
            Get-NRRealizeCommand -Kind nrpt -Declared $nrpt -Actual $null |
                Should-Be ("Add-DnsClientNrptRule -Namespace @('.a', '.b') " +
                    "-NameServers @('0.0.0.0') -DisplayName 'Block' " +
                    "-Comment 'c' -DirectAccessEnabled `$True")
            $dynamic = [ordered]@{ kind = 'dynamicKeyword'; keyword = 'kw'
                addresses = @('192.0.2.1'); autoResolve = $false
            }
            Get-NRRealizeCommand -Kind dynamicKeyword -Declared $dynamic `
                -Actual ([ordered]@{ id = '{DK}'; keyword = 'kw'
                    addresses = @('192.0.2.2'); autoResolve = $false
                }) |
                Should-MatchString 'Set-NetFirewallDynamicKeywordAddress'
            Get-NRRealizeCommand -Kind dynamicKeyword -Declared $dynamic `
                -Actual $null | Should-MatchString 'New-NetFirewallDynamicKeywordAddress'
            $profile = [ordered]@{ kind = 'profile'; name = 'Public'
                enabled = $false
            }
            Get-NRRealizeCommand -Kind profile -Declared $profile `
                -Actual ([ordered]@{ name = 'Public'; enabled = $true }) |
                Should-Be 'Set-NetFirewallProfile -Name Public -Enabled $False'
        }
        It 'rejects identity-less declare input and reports multiple errors' {
            $path = Join-Path $TestDrive 'decl3.json'
            '{"deviations":[],"accepted":[]}' | Set-Content $path
            { Invoke-NRDeclare -Path $path -InputText '{"kind":"nrpt"}' `
                    -PolicyId @('inbox') } | Should-Throw '*nrpt declaration without identity'
            { Invoke-NRDeclare -Path $path `
                    -InputText '[{"kind":"profile","name":"Sideways"},{"kind":"nrpt","bogus":1,"namespace":[".a"]}]' `
                    -PolicyId @('inbox') } | Should-Throw '*;*'
        }
    }

    Describe 'report declared-set sections in isolation' {
        It 'handles snapshots with one populated declared-set section' {
            $dynamic = ConvertTo-NRDeclaredSetEntry -Kind dynamicKeyword -Source (
                [pscustomobject]@{ Id = '{DK}'; Keyword = 'kw'
                    Addresses = @('192.0.2.1')
                })
            $snapshot = New-Snapshot @{ dynamicKeywords = @($dynamic) }
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:emptyDeclaration -RecordSummary $null
            $report.Summary.dynamicUndeclared[0].Keyword | Should-Be 'kw'
            $report.Summary.profileActiveDiff.Count | Should-Be 0
            $onlyNrpt = New-Snapshot @{ nrpt = @(New-NrptEntry) }
            (Get-NRReport -Snapshot $onlyNrpt `
                -Declaration $script:emptyDeclaration `
                -RecordSummary $null).Attention[0].Kind |
                Should-Be 'undeclared-nrpt'
        }
    }

    Describe 'declaration mutant killers' {
        It 'handles numeric booleans, missing identities, and empty input' {
            $entry = ConvertTo-NRDeclarationEntry -InputObject (
                '{"kind":"deviation","name":"R","enabled":1}' | ConvertFrom-Json -AsHashtable)
            $entry.enabled | Should-BeTrue
            @($entry.Keys).Count | Should-Be 3
            { ConvertTo-NRDeclarationEntry -InputObject (
                    '{"name":"R"}' | ConvertFrom-Json -AsHashtable) } |
                Should-Throw '*needs a kind*'
            Get-NRDeclarationIdentity -Kind deviation -Entry ([ordered]@{}) |
                Should-Be ''
            $path = Join-Path $TestDrive 'decl4.json'
            '{"deviations":[],"accepted":[]}' | Set-Content $path
            { Invoke-NRDeclare -Path $path -InputText '  ' `
                    -PolicyId @('inbox') } | Should-Throw '*needs declaration JSON*'
            (Read-NRDeclarationFile -Path (Join-Path $TestDrive 'none.json')).Nrpt.Count |
                Should-Be 0
            '[]' | Set-Content $path
            (Read-NRDeclarationFile -Path $path).Accepted.Count | Should-Be 0
        }
        It 'reports missing and duplicate identities directly' {
            $declaration = [pscustomobject]@{
                Deviations = @(); Accepted = @(
                    [ordered]@{ kind = 'accepted'; templateKey = 'k'; signal = 'service-missing' }
                    [ordered]@{ kind = 'accepted'; templateKey = 'K'; signal = 'service-missing' }
                    [ordered]@{ kind = 'accepted'; templateKey = 'k'; signal = 'program-missing' }
                    [ordered]@{ kind = 'accepted'; templateKey = 'missing-signal' }
                    [ordered]@{ kind = 'accepted'; templateKey = 'unknown'; signal = 'baseline-deviation' }
                    [ordered]@{ kind = 'accepted'; signal = 'service-missing' }
                )
                Profiles = @(); Nrpt = @(); DynamicKeywords = @()
            }
            $errors = @(Get-NRDeclarationError -Declaration $declaration `
                    -PolicyId @('inbox'))
            @($errors | Where-Object { $_ -match 'duplicate accepted' }).Count |
                Should-Be 1
            $errors -join "`n" | Should-MatchString 'without identity'
            $errors -join "`n" | Should-MatchString 'has no signal'
            $errors -join "`n" | Should-MatchString "unknown signal 'baseline-deviation'"
            @(Get-NRDeclarationEntryError -Kind accepted `
                    -Entry ([ordered]@{ templateKey = 'k' }) -PolicyId @('inbox')).Count |
                Should-Be 1
            @(Get-NRDeclarationEntryError -Kind deviation `
                    -Entry ([ordered]@{ name = 'A'; policy = 'inbox'; enabled = $true; signal = 'nope' }) `
                    -PolicyId @('inbox')).Count | Should-Be 1
        }
        It 'keeps accepted signal vocabulary in sync with code and docs' {
            $expected = @('inbound-allow',
                'any-program-specific-port-inbound-allow', 'service-missing',
                'program-missing', 'package-missing', 'package-version-old',
                'package-family-missing', 'package-family-unknown-origin',
                'group-version-mismatch', 'owner-missing', 'interface-missing',
                'hns-network-missing', 'exact-duplicate', 'superseded-version')
            @($script:NRAcceptedSignal) | Should-BeCollection $expected
            $garbage = Get-Content -LiteralPath "$PSScriptRoot/../src/PSNetRules.Garbage.ps1" -Raw
            $garbageSignal = @(
                [regex]::Matches($garbage, "Signal '([^']+)'") |
                    ForEach-Object { $_.Groups[1].Value }
                    [regex]::Matches($garbage, "@\('[^']+', '([^']+)', '(?:high|medium|low)',\s*\{") |
                        ForEach-Object { $_.Groups[1].Value }
                    ) | Sort-Object -Unique
                    @($garbageSignal) | Should-BeCollection @(
                        @($expected[2..($expected.Count - 1)]) + 'baseline-deviation' |
                            Sort-Object)
            $report = Get-Content -LiteralPath "$PSScriptRoot/../src/PSNetRules.Report.ps1" -Raw
            foreach ($signal in $expected[0..1]) {
                $report | Should-MatchString "'$signal'"
            }
            foreach ($path in '../docs/spec.md',
                '../docs/report-and-declare-formats.md') {
                $text = Get-Content -LiteralPath "$PSScriptRoot/$path" -Raw
                foreach ($signal in $expected) {
                    $text | Should-MatchString ([regex]::Escape($signal))
                }
            }
        }
        It 'skips unknown fields and uses actual identity in commands' {
            $declared = [ordered]@{ kind = 'nrpt'; namespace = @('.a')
                bogus = 'x'; comment = 'c'
            }
            Get-NRRealizeCommand -Kind nrpt -Declared $declared `
                -Actual ([ordered]@{ id = '{N}'; namespace = @('.a')
                    comment = 'old'
                }) |
                Should-Be "Set-DnsClientNrptRule -Name '{N}' -Comment 'c'"
            $profile = ConvertTo-NRDeclaredSetEntry -Kind profile -Source (
                [pscustomobject]@{ Name = 'Public' })
            ($profile.logMaxSizeKilobytes -is [string]) | Should-BeFalse
        }
    }

    Describe 'deviation enabled presence' {
        It 'does not report missing enabled when present' {
            $declaration = [pscustomobject]@{
                Deviations = @([ordered]@{ kind = 'deviation'; name = 'A'
                        policy = 'inbox'; enabled = $true
                    })
                Accepted = @(); Profiles = @(); Nrpt = @(); DynamicKeywords = @()
            }
            @(Get-NRDeclarationError -Declaration $declaration `
                    -PolicyId @('inbox')).Count | Should-Be 0
        }
    }
}
