BeforeAll {
    Import-Module "$PSScriptRoot/../../src/Redesign/PSNetRules.Declaration.psm1" -Force
    Import-Module "$PSScriptRoot/../../src/Redesign/PSNetRules.Report.psm1" -Force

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
        param([string[]] $Namespace = @('.web.nhk'))
        $source = [pscustomobject]@{
            Name = '{GUID}'; Namespace = $Namespace
            NameServers = @('0.0.0.0'); DisplayName = 'Block web.nhk'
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
            dynamicKeywords = @()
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
            profiles = @(New-ProfileEntry); nrpt = @(New-NrptEntry) }
        $report = Get-NRReport -Snapshot $snapshot `
            -Declaration $script:emptyDeclaration -RecordSummary $null
        @($report.Attention.Kind) |
            Should-BeCollection @('undeclared-profile', 'undeclared-nrpt')
        $report.Attention[0].Declaration.kind | Should-Be 'profile'
        $report.Attention[0].Declaration.defaultInboundAction | Should-Be 'Block'
        $report.Attention[1].Declaration.namespace |
            Should-BeCollection @('.web.nhk')
        Format-NRReport -Report $report | Should-MatchString 'Declare: \{"kind":"nrpt"'
    }
    It 'is silent once declared, and flags mismatch with a command' {
        $profile = New-ProfileEntry
        $declaration = [pscustomobject]@{
            Deviations = @(); Accepted = @(); Nrpt = @()
            DynamicKeywords = @()
            Profiles = @(Get-NRDeclarationSnippet -Kind profile -Entry $profile)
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
            nrpt = @((New-NrptEntry), (New-NrptEntry)) }
        $report = Get-NRReport -Snapshot $snapshot `
            -Declaration $script:emptyDeclaration -RecordSummary $null
        @($report.Attention.Kind) -contains 'duplicate-nrpt' | Should-BeTrue
        $declaration = [pscustomobject]@{
            Deviations = @(); Accepted = @(); Profiles = @()
            DynamicKeywords = @()
            Nrpt = @(Get-NRDeclarationSnippet -Kind nrpt -Entry (New-NrptEntry))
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
                Addresses = @('192.0.2.1'); AutoResolve = $false })
        $declaration = [pscustomobject]@{
            Deviations = @(); Accepted = @(); Nrpt = @()
            DynamicKeywords = @()
            Profiles = @(Get-NRDeclarationSnippet -Kind profile -Entry $profile)
        }
        $snapshot = New-Snapshot @{
            profiles = @($profile); activeProfiles = @($active)
            dynamicKeywords = @($dynamic) }
        $report = Get-NRReport -Snapshot $snapshot `
            -Declaration $declaration -RecordSummary $null
        $report.Attention.Count | Should-Be 0
        $report.Summary.dynamicUndeclared[0].Keyword | Should-Be 'kw'
        $report.Summary.profileActiveDiff[0] |
            Should-MatchString 'Public: defaultInboundAction'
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
        $input = '{"kind":"nrpt","namespace":[".web.nhk"],"nameServers":["0.0.0.0"]}'
        Invoke-NRDeclare -Path $script:path -InputText $input -PolicyId @('inbox') |
            Should-MatchString "Added nrpt declaration '.web.nhk'"
        Invoke-NRDeclare -Path $script:path -InputText $input -PolicyId @('inbox') |
            Should-MatchString 'Unchanged nrpt'
        $changed = '{"kind":"nrpt","namespace":[".web.nhk"],"nameServers":["127.0.0.1"]}'
        Invoke-NRDeclare -Path $script:path -InputText $changed -PolicyId @('inbox') |
            Should-MatchString 'Replaced nrpt.*nameServers'
        (Read-NRDeclarationFile -Path $script:path).Nrpt[0]['nameServers'] |
            Should-BeCollection @('127.0.0.1')
    }
    It 'accepts an array and WhatIf writes nothing' {
        $input = '[{"kind":"accepted","templateKey":"k"},' +
            '{"kind":"profile","name":"Public","enabled":true}]'
        Invoke-NRDeclare -Path $script:path -InputText $input `
            -PolicyId @('inbox') -WhatIf | Should-MatchString 'Added accepted'
        (Read-NRDeclarationFile -Path $script:path).Accepted.Count | Should-Be 0
        $null = Invoke-NRDeclare -Path $script:path -InputText $input -PolicyId @('inbox')
        (Read-NRDeclarationFile -Path $script:path).Profiles.Count | Should-Be 1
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
            Nrpt = @(
                [ordered]@{ kind = 'nrpt'; namespace = @('.a') }
                [ordered]@{ kind = 'nrpt'; namespace = @('.A') }
            )
        }
        @(Get-NRDeclarationError -Declaration $declaration -PolicyId @('inbox')) |
            Should-MatchString 'duplicate nrpt'
    }
}
