BeforeAll {
    Import-Module "$PSScriptRoot/../../src/Redesign/PSNetRules.Report.psm1" -Force

    function New-Record {
        param([hashtable] $Override = @{})
        $record = @{
            name = 'Inbox-Rule'; class = 'inbox'; disposition = 'deviation'
            policyId = 'inbox'; enabled = $true; direction = 'Inbound'
            action = 'Allow'; protocol = 'TCP'; localPort = '3389'
            program = '%SystemRoot%\system32\svchost.exe'
            templateKey = 'inbox|Inbound|Allow|TCP|3389|Any|Any|inbox-rule'
            anomalies = @()
            deviation = [pscustomobject]@{
                EnabledDiffers = $false; BaselineEnabled = $true; ChangedFields = @()
            }
        }
        foreach ($key in $Override.Keys) { $record[$key] = $Override[$key] }
        $record
    }
    function New-Snapshot {
        param($Rules)
        @{
            capturedAt = '2026-12-19T12:00:00+09:00'; fullCheck = $true
            classCounts = [ordered]@{ inbox = 1 }; rules = $Rules
            nrpt = @(); packages = @()
        }
    }
    $script:noDeclarations = [pscustomobject]@{ Deviations = @(); Accepted = @() }
}

Describe 'Read-NRDeclarationFile' {
    It 'returns empty declarations for a missing file' {
        $result = Read-NRDeclarationFile -Path (Join-Path $TestDrive 'missing.json')
        $result.Deviations.Count | Should-Be 0
        $result.Accepted.Count | Should-Be 0
    }
    It 'reads deviations and accepted keys' {
        $path = Join-Path $TestDrive 'declarations.json'
        @{
            deviations = @(@{ policy = 'inbox'; name = 'Inbox-Rule'; enabled = $true })
            accepted   = @(@{ templateKey = 'k1' })
        } | ConvertTo-Json -Depth 4 | Set-Content $path
        $result = Read-NRDeclarationFile -Path $path
        $result.Deviations[0].name | Should-Be 'Inbox-Rule'
        $result.Accepted[0].templateKey | Should-Be 'k1'
    }
    It 'tolerates a file without either section' {
        $path = Join-Path $TestDrive 'empty.json'
        '{}' | Set-Content $path
        (Read-NRDeclarationFile -Path $path).Deviations.Count | Should-Be 0
    }
}

Describe 'Get-NRReport' {
    It 'is empty and exit 0 when nothing needs attention' {
        $report = Get-NRReport -Snapshot (New-Snapshot @(New-Record)) `
            -Declaration $script:noDeclarations -RecordSummary $null
        $report.Attention.Count | Should-Be 0
        $report.ExitCode | Should-Be 0
        Format-NRReport -Report $report | Should-MatchString 'Nothing needs attention'
    }
    It 'flags an undeclared deviation with snippet and command' {
        $rule = New-Record @{
            deviation = [pscustomobject]@{
                EnabledDiffers = $true; BaselineEnabled = $false; ChangedFields = @('Enabled')
            }
        }
        $report = Get-NRReport -Snapshot (New-Snapshot @($rule)) `
            -Declaration $script:noDeclarations -RecordSummary $null
        $report.ExitCode | Should-Be 1
        $report.Attention[0].Kind | Should-Be 'undeclared-deviation'
        $report.Attention[0].Snippet | Should-MatchString 'Inbox-Rule'
        $report.Attention[0].Command | Should-MatchString 'Set-NetFirewallRule'
        Format-NRReport -Report $report | Should-MatchString 'undeclared-deviation'
    }
    It 'flags declared-but-not-realized and orphan declarations' {
        $declarations = [pscustomobject]@{
            Deviations = @(
                [pscustomobject]@{ policy = 'inbox'; name = 'Inbox-Rule'; enabled = $false }
                [pscustomobject]@{ policy = 'inbox'; name = 'Gone-Rule'; enabled = $true }
            )
            Accepted   = @()
        }
        $report = Get-NRReport -Snapshot (New-Snapshot @(New-Record)) `
            -Declaration $declarations -RecordSummary $null
        @($report.Attention.Kind) |
            Should-BeCollection @('declared-deviation-not-realized', 'orphan-declaration')
    }
    It 'flags non-Enabled field deviations, anomalies, and duplicates' {
        $rule = New-Record @{
            anomalies = @('specific-port')
            deviation = [pscustomobject]@{
                EnabledDiffers = $false; BaselineEnabled = $true
                ChangedFields  = @('Protocol')
            }
        }
        $report = Get-NRReport -Snapshot (New-Snapshot @($rule, $rule)) `
            -Declaration $script:noDeclarations -RecordSummary $null
        @($report.Attention.Kind) | Should-ContainCollection 'undeclared-field-deviation'
        @($report.Attention.Kind) | Should-ContainCollection 'class-anomaly'
        @($report.Attention.Kind) | Should-ContainCollection 'duplicate-template'
    }
    It 'flags any-program ports unless accepted, and new inbound allows' {
        $msi = New-Record @{
            name = '{33333333-3333-3333-3333-333333333333}'; class = 'residual'
            disposition = 'report'; policyId = $null; program = 'Any'
            localPort = '32683'; templateKey = 'residual-key'; deviation = $null
        }
        $report = Get-NRReport -Snapshot (New-Snapshot @($msi)) `
            -Declaration $script:noDeclarations -RecordSummary $null
        $report.Attention[0].Kind | Should-Be 'any-program-port'
        $accepted = [pscustomobject]@{
            Deviations = @()
            Accepted   = @([pscustomobject]@{ templateKey = 'residual-key' })
        }
        (Get-NRReport -Snapshot (New-Snapshot @($msi)) -Declaration $accepted `
                -RecordSummary $null).Attention.Count | Should-Be 0
        $summary = [pscustomobject]@{
            Templates = @{
                'residual-key' = [pscustomobject]@{ FirstSeen = '2026-12-19T12:00:00+09:00' }
            }
        }
        $newRule = New-Record @{
            name = '{44444444-4444-4444-4444-444444444444}'; class = 'guid-program'
            disposition = 'report'; policyId = $null; program = 'C:\App\app.exe'
            localPort = 'Any'; templateKey = 'residual-key'; deviation = $null
        }
        $newReport = Get-NRReport -Snapshot (New-Snapshot @($newRule)) `
            -Declaration $script:noDeclarations -RecordSummary $summary
        $newReport.Attention[0].Kind | Should-Be 'new-inbound-allow'
    }
}

Describe 'Mutant-hardening assertions' {
    It 'names the orphan declaration, not the present one' {
        $declarations = [pscustomobject]@{
            Deviations = @(
                [pscustomobject]@{ policy = 'inbox'; name = 'Inbox-Rule'; enabled = $true }
                [pscustomobject]@{ policy = 'inbox'; name = 'Gone-Rule'; enabled = $true }
            )
            Accepted   = @()
        }
        $report = Get-NRReport -Snapshot (New-Snapshot @(New-Record)) `
            -Declaration $declarations -RecordSummary $null
        $report.Attention.Count | Should-Be 1
        $report.Attention[0].Kind | Should-Be 'orphan-declaration'
        $report.Attention[0].Name | Should-Be 'Gone-Rule'
    }
    It 'does not flag a previously seen inbound rule as new' {
        $rule = New-Record @{
            name = '{55555555-5555-5555-5555-555555555555}'; class = 'guid-program'
            disposition = 'report'; policyId = $null; program = 'C:\App\app.exe'
            localPort = 'Any'; templateKey = 'seen-key'; deviation = $null
        }
        $summary = [pscustomobject]@{
            Templates = @{
                'seen-key' = [pscustomobject]@{ FirstSeen = '2026-12-01T12:00:00+09:00' }
            }
        }
        $report = Get-NRReport -Snapshot (New-Snapshot @($rule)) `
            -Declaration $script:noDeclarations -RecordSummary $summary
        $report.Attention.Count | Should-Be 0
    }
    It 'formats attention items with and without snippet and command' {
        $withBoth = New-Record @{
            deviation = [pscustomobject]@{
                EnabledDiffers = $true; BaselineEnabled = $false; ChangedFields = @('Enabled')
            }
        }
        $text = Format-NRReport -Report (Get-NRReport -Snapshot (New-Snapshot @($withBoth)) `
                -Declaration $script:noDeclarations -RecordSummary $null)
        $text | Should-NotMatchString 'Nothing needs attention'
        $text | Should-MatchString 'Declare:'
        $text | Should-MatchString 'Command:'
        $anomalyOnly = New-Record @{ anomalies = @('specific-port') }
        $text2 = Format-NRReport -Report (Get-NRReport -Snapshot (New-Snapshot @($anomalyOnly)) `
                -Declaration $script:noDeclarations -RecordSummary $null)
        $text2 | Should-MatchString 'class-anomaly'
        $text2 | Should-NotMatchString 'Declare:'
        $text2 | Should-NotMatchString 'Command:'
    }
    It 'reports the first duplicate instance name' {
        $first = New-Record @{ name = 'First-Rule' }
        $second = New-Record @{ name = 'Second-Rule' }
        $report = Get-NRReport -Snapshot (New-Snapshot @($first, $second)) `
            -Declaration $script:noDeclarations -RecordSummary $null
        $dup = $report.Attention | Where-Object { $_.Kind -eq 'duplicate-template' }
        $dup.Name | Should-Be 'First-Rule'
        $dup.Detail | Should-MatchString '2 instances'
    }
}

Describe 'external store rules in report' {
    It 'shows none when there are no external rules' {
        $snapshot = New-Snapshot @((New-Record))
        $snapshot.externalRules = @()
        $snapshot.previousExternalNames = @()
        $report = Get-NRReport -Snapshot $snapshot `
            -Declaration $script:noDeclarations -RecordSummary $null
        Format-NRReport -Report $report | Should-MatchString '管理対象外ストア由来: なし'
        $report.ExitCode | Should-Be 0
    }
    It 'summarizes GPO rules and flags new inbound allow' {
        $snapshot = New-Snapshot @((New-Record))
        $snapshot.externalRules = @(
            @{ name = 'Gpo-In'; direction = 'Inbound'; action = 'Allow'
                enabled = $true; source = 'GroupPolicy' }
            @{ name = 'Gpo-Out'; direction = 'Outbound'; action = 'Allow'
                enabled = $true; source = 'GroupPolicy' }
            @{ name = 'Mdm-In'; direction = 'Inbound'; action = 'Block'
                enabled = $true; source = 'MDM' }
        )
        $snapshot.previousExternalNames = @('Gpo-Out', 'Mdm-In', 'Gone')
        $report = Get-NRReport -Snapshot $snapshot `
            -Declaration $script:noDeclarations -RecordSummary $null
        $report.ExitCode | Should-Be 1
        @($report.Attention | Where-Object { $_.Kind -eq 'new-external-inbound-allow' }).Count |
            Should-Be 1
        $text = Format-NRReport -Report $report
        $text | Should-MatchString 'GroupPolicy 2件'
        $text | Should-MatchString 'MDM 1件'
        $text | Should-MatchString '管理対象外ストア由来の減少: 1件'
    }
    It 'does not flag known or disabled external rules' {
        $snapshot = New-Snapshot @((New-Record))
        $snapshot.externalRules = @(
            @{ name = 'Gpo-In'; direction = 'Inbound'; action = 'Allow'
                enabled = $false; source = 'GroupPolicy' }
        )
        $snapshot.previousExternalNames = @()
        $report = Get-NRReport -Snapshot $snapshot `
            -Declaration $script:noDeclarations -RecordSummary $null
        $report.ExitCode | Should-Be 0
    }
}

Describe 'external attention conditions' {
    It 'requires every condition' {
        $cases = @(
            @{ name = 'Known'; direction = 'Inbound'; action = 'Allow'; enabled = $true; source = 'GroupPolicy' }
            @{ name = 'Out'; direction = 'Outbound'; action = 'Allow'; enabled = $true; source = 'GroupPolicy' }
            @{ name = 'Block'; direction = 'Inbound'; action = 'Block'; enabled = $true; source = 'GroupPolicy' }
            @{ name = 'Off'; direction = 'Inbound'; action = 'Allow'; enabled = $false; source = 'GroupPolicy' }
        )
        $snapshot = New-Snapshot @((New-Record))
        $snapshot.externalRules = $cases
        $snapshot.previousExternalNames = @('Known')
        $report = Get-NRReport -Snapshot $snapshot `
            -Declaration $script:noDeclarations -RecordSummary $null
        $report.ExitCode | Should-Be 0
        Format-NRReport -Report $report |
            Should-NotMatchString '管理対象外ストア由来の減少'
    }
}
