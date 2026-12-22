Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"

        function New-Record {
            param([hashtable] $Override = @{})
            $record = @{
                name = 'Inbox-Rule'; class = 'inbox'; disposition = 'deviation'
                policyId = 'inbox'; enabled = $true; direction = 'Inbound'
                action = 'Allow'; protocol = 'TCP'; localPort = '3389'
                program     = '%SystemRoot%\system32\svchost.exe'
                templateKey = 'inbox|Inbound|Allow|TCP|3389|Any|Any|inbox-rule'
                anomalies   = @()
                deviation   = [pscustomobject]@{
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
                nrpt = @(); packages = @(); profiles = @(); activeProfiles = @()
                dynamicKeywords = @(); externalRules = @()
                previousExternalKeys = $null; summaryClasses = @()
                previousClassCounts = $null; previousBaselineHash = $null
                baselineHash = 'base'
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
                accepted   = @(@{ templateKey = 'k1'; signal = 'service-missing' })
            } | ConvertTo-Json -Depth 4 | Set-Content $path
            $result = Read-NRDeclarationFile -Path $path
            $result.Deviations[0].name | Should-Be 'Inbox-Rule'
            $result.Accepted[0].signal | Should-Be 'service-missing'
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
        It 'flags a deviation rule with no baseline rule' {
            $rule = New-Record @{
                deviation = [pscustomobject]@{
                    EnabledDiffers = $false; BaselineEnabled = $null; ChangedFields = @()
                }
            }
            $report = Get-NRReport -Snapshot (New-Snapshot @($rule)) `
                -Declaration $script:noDeclarations -RecordSummary $null
            $report.ExitCode | Should-Be 1
            @($report.Attention.Kind) | Should-BeCollection @('deviation-baseline-missing')
            $report.Attention[0].Detail | Should-MatchString 'No baseline rule'
        }
        It 'flags declared-but-not-realized and orphan declarations' {
            $declarations = [pscustomobject]@{
                Deviations = @(
                    [ordered]@{ policy = 'inbox'; name = 'Inbox-Rule'; enabled = $false }
                    [ordered]@{ policy = 'inbox'; name = 'Gone-Rule'; enabled = $true }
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
                    ChangedFields = @('Protocol')
                }
            }
            $report = Get-NRReport -Snapshot (New-Snapshot @($rule, $rule)) `
                -Declaration $script:noDeclarations -RecordSummary $null
            @($report.Attention.Kind) | Should-ContainCollection 'undeclared-field-deviation'
            @($report.Attention.Kind) | Should-ContainCollection 'class-anomaly'
            @($report.Attention.Kind) | Should-ContainCollection 'duplicate-template'
        }
        It 'flags inbound allows by accepted signal and first-seen state' {
            $anyProgram = New-Record @{
                name = 'Example-Service-In'; class = 'residual'
                disposition = 'report'; policyId = $null; program = 'Any'
                localPort = '12345'; templateKey = 'residual-key'; deviation = $null
            }
            $report = Get-NRReport -Snapshot (New-Snapshot @($anyProgram)) `
                -Declaration $script:noDeclarations -RecordSummary $null
            $report.Attention[0].Kind |
                Should-Be 'any-program-specific-port-inbound-allow'
            $report.Attention[0].Detail |
                Should-MatchString 'seen before this capture'
            $report.Attention[0].Declaration.signal |
                Should-Be 'any-program-specific-port-inbound-allow'
            $weakAccepted = [pscustomobject]@{
                Deviations = @()
                Accepted   = @([ordered]@{ templateKey = 'residual-key'; signal = 'inbound-allow' })
            }
            (Get-NRReport -Snapshot (New-Snapshot @($anyProgram)) `
                -Declaration $weakAccepted -RecordSummary $null).Attention.Count |
                Should-Be 1
            $strongAccepted = [pscustomobject]@{
                Deviations = @()
                Accepted   = @([ordered]@{
                        templateKey = 'residual-key'
                        signal      = 'any-program-specific-port-inbound-allow'
                    })
            }
            (Get-NRReport -Snapshot (New-Snapshot @($anyProgram)) `
                -Declaration $strongAccepted -RecordSummary $null).Attention.Count |
                Should-Be 0
            $summary = [pscustomobject]@{
                Templates = @{
                    'residual-key' = [pscustomobject]@{ FirstSeen = '2026-12-19T12:00:00+09:00' }
                }
            }
            $newAnyProgram = Get-NRReport -Snapshot (New-Snapshot @($anyProgram)) `
                -Declaration $script:noDeclarations -RecordSummary $summary
            $newAnyProgram.Attention[0].Kind |
                Should-Be 'any-program-specific-port-inbound-allow'
            $newAnyProgram.Attention[0].Detail |
                Should-MatchString 'first seen in this capture'
            $newRule = New-Record @{
                name = 'Example-App-In'; class = 'guid-program'
                disposition = 'report'; policyId = $null; program = 'C:\App\app.exe'
                localPort = '12345'; templateKey = 'residual-key'; deviation = $null
            }
            $newReport = Get-NRReport -Snapshot (New-Snapshot @($newRule)) `
                -Declaration $script:noDeclarations -RecordSummary $summary
            $newReport.Attention[0].Kind | Should-Be 'inbound-allow'
            $newReport.Attention[0].Detail |
                Should-MatchString 'first seen in this capture'
            $newReport.Attention[0].Declaration.signal | Should-Be 'inbound-allow'
            (Get-NRReport -Snapshot (New-Snapshot @($newRule)) `
                -Declaration $weakAccepted -RecordSummary $summary).Attention.Count |
                Should-Be 0
            (Get-NRReport -Snapshot (New-Snapshot @($newRule)) `
                -Declaration $strongAccepted -RecordSummary $summary).Attention.Count |
                Should-Be 0
        }
    }

    Describe 'Mutant-hardening assertions' {
        It 'names the orphan declaration, not the present one' {
            $declarations = [pscustomobject]@{
                Deviations = @(
                    [ordered]@{ policy = 'inbox'; name = 'Inbox-Rule'; enabled = $true }
                    [ordered]@{ policy = 'inbox'; name = 'Gone-Rule'; enabled = $true }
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
            $snapshot.previousExternalKeys = @()
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:noDeclarations -RecordSummary $null
            Format-NRReport -Report $report | Should-MatchString '管理対象外ストア由来: なし'
            $report.ExitCode | Should-Be 0
        }
        It 'summarizes GPO rules and flags new inbound allow' {
            $snapshot = New-Snapshot @((New-Record))
            $snapshot.externalRules = @(
                @{ name = 'Gpo-In'; displayName = 'GPO In'; group = ''
                    direction = 'Inbound'; action = 'Allow'
                    enabled = $true; source = 'GroupPolicy'
                }
                @{ name = 'Gpo-Out'; displayName = 'GPO Out'; group = ''
                    direction = 'Outbound'; action = 'Allow'
                    enabled = $true; source = 'GroupPolicy'
                }
                @{ name = 'Mdm-In'; displayName = 'MDM In'; group = ''
                    direction = 'Inbound'; action = 'Block'
                    enabled = $true; source = 'MDM'
                }
                @{ name = 'Future-In'; displayName = 'Future In'; group = ''
                    direction = 'Inbound'; action = 'Block'
                    enabled = $true; source = 'FutureStore'
                }
            )
            $snapshot.previousExternalKeys = @(
                'GroupPolicy||GPO Out|Outbound', 'MDM||MDM In|Inbound',
                'FutureStore||Future In|Inbound', 'GroupPolicy||Gone|Inbound')
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:noDeclarations -RecordSummary $null
            $report.ExitCode | Should-Be 1
            @($report.Attention | Where-Object { $_.Kind -eq 'new-external-inbound-allow' }).Count |
                Should-Be 1
            $text = Format-NRReport -Report $report
            $text | Should-MatchString 'GroupPolicy 2件'
            $text | Should-MatchString 'MDM 1件'
            $text | Should-MatchString 'FutureStore 1件'
            $text | Should-MatchString '管理対象外ストア由来の減少: 1件'
        }
        It 'does not flag known or disabled external rules' {
            $snapshot = New-Snapshot @((New-Record))
            $snapshot.externalRules = @(
                @{ name = 'Gpo-In'; displayName = 'GPO In'; group = ''
                    direction = 'Inbound'; action = 'Allow'
                    enabled = $false; source = 'GroupPolicy'
                }
            )
            $snapshot.previousExternalKeys = @()
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:noDeclarations -RecordSummary $null
            $report.ExitCode | Should-Be 0
        }
    }

    Describe 'external attention conditions' {
        It 'requires every condition' {
            $cases = @(
                @{ name = '{new-guid}'; displayName = 'Known'; group = ''; direction = 'Inbound'; action = 'Allow'; enabled = $true; source = 'GroupPolicy' }
                @{ name = 'Out'; displayName = 'Out'; group = ''; direction = 'Outbound'; action = 'Allow'; enabled = $true; source = 'GroupPolicy' }
                @{ name = 'Block'; displayName = 'Block'; group = ''; direction = 'Inbound'; action = 'Block'; enabled = $true; source = 'GroupPolicy' }
                @{ name = 'Off'; displayName = 'Off'; group = ''; direction = 'Inbound'; action = 'Allow'; enabled = $false; source = 'GroupPolicy' }
            )
            $snapshot = New-Snapshot @((New-Record))
            $snapshot.externalRules = $cases
            # Known under a fresh GUID name: same key, so not new.
            $snapshot.previousExternalKeys = @('GroupPolicy||Known|Inbound')
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:noDeclarations -RecordSummary $null
            $report.ExitCode | Should-Be 0
            Format-NRReport -Report $report |
                Should-NotMatchString '管理対象外ストア由来の減少'
        }
    }

    Describe 'external identity across GUID churn' {
        It 'stays silent when Dynamic rules are recreated under new GUIDs' {
            $snapshot = New-Snapshot @((New-Record))
            $snapshot.externalRules = @(
                @{ name = '{22222222-2222-2222-2222-222222222222}'
                    displayName = 'ICS DHCP'; group = '@ipnathlp.dll,-140'
                    direction = 'Inbound'; action = 'Allow'
                    enabled = $true; source = 'Dynamic'
                }
            )
            $snapshot.previousExternalKeys = @('Dynamic|@ipnathlp.dll,-140|ICS DHCP|Inbound')
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:noDeclarations -RecordSummary $null
            $report.ExitCode | Should-Be 0
            Format-NRReport -Report $report | Should-MatchString 'Dynamic 1件'
        }
        It 'flags a genuinely new display name once' {
            $snapshot = New-Snapshot @((New-Record))
            $rule = @{ name = '{33333333-3333-3333-3333-333333333333}'
                displayName = 'ICS New'; group = '@ipnathlp.dll,-140'
                direction = 'Inbound'; action = 'Allow'
                enabled = $true; source = 'Dynamic'
            }
            $snapshot.externalRules = @($rule, $rule)
            $snapshot.previousExternalKeys = @('Dynamic|@ipnathlp.dll,-140|ICS DHCP|Inbound')
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:noDeclarations -RecordSummary $null
            @($report.Attention |
                    Where-Object { $_.Kind -eq 'new-external-inbound-allow' }).Count |
                    Should-Be 1
        }
        It 'flags nothing on a first capture or old-format records' {
            foreach ($previous in $null, 'absent') {
                $snapshot = New-Snapshot @((New-Record))
                $snapshot.externalRules = @(
                    @{ name = '{44444444-4444-4444-4444-444444444444}'
                        displayName = 'ICS DHCP'; group = ''
                        direction = 'Inbound'; action = 'Allow'
                        enabled = $true; source = 'Dynamic'
                    }
                )
                if ($previous -ne 'absent') {
                    $snapshot.previousExternalKeys = $previous
                }
                $report = Get-NRReport -Snapshot $snapshot `
                    -Declaration $script:noDeclarations -RecordSummary $null
                $report.ExitCode | Should-Be 0
                $report.Summary.externalRemoved | Should-Be 0
                Format-NRReport -Report $report |
                    Should-NotMatchString '管理対象外ストア由来の減少'
            }
        }
    }

    Describe 'external identity group distinction' {
        It 'flags the same display name arriving under another group' {
            $snapshot = New-Snapshot @((New-Record))
            $snapshot.externalRules = @(
                @{ name = '{55555555-5555-5555-5555-555555555555}'
                    displayName = 'ICS DHCP'; group = '@other.dll,-1'
                    direction = 'Inbound'; action = 'Allow'
                    enabled = $true; source = 'Dynamic'
                }
            )
            $snapshot.previousExternalKeys =
            @('Dynamic|@ipnathlp.dll,-140|ICS DHCP|Inbound')
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:noDeclarations -RecordSummary $null
            @($report.Attention |
                    Where-Object { $_.Kind -eq 'new-external-inbound-allow' }).Count |
                    Should-Be 1
        }
    }

    Describe 'declared-set sections in isolation' {
        It 'reports each section independently of the others' {
            $nrpt = [ordered]@{ id = '{N}'; namespace = @('.a'); nameServers = @()
                displayName = ''; comment = ''
            }
            $snapshot = New-Snapshot @(); $snapshot.nrpt = @($nrpt)
            (Get-NRReport -Snapshot $snapshot -Declaration $script:noDeclarations `
                -RecordSummary $null).Attention[0].Kind |
                Should-Be 'undeclared-nrpt'
            $dynamic = [ordered]@{ id = '{D}'; keyword = 'kw'
                addresses = @('192.0.2.1'); autoResolve = $false
            }
            $snapshot2 = New-Snapshot @()
            $snapshot2.nrpt = @(); $snapshot2.dynamicKeywords = @($dynamic)
            $report2 = Get-NRReport -Snapshot $snapshot2 `
                -Declaration $script:noDeclarations -RecordSummary $null
            $report2.Summary.dynamicUndeclared[0].Keyword | Should-Be 'kw'
            $report2.Summary.profileActiveDiff.Count | Should-Be 0
            $profile = [ordered]@{ name = 'Public'; enabled = $true }
            $snapshot3 = New-Snapshot @(); $snapshot3.profiles = @($profile)
            (Get-NRReport -Snapshot $snapshot3 `
                -Declaration $script:noDeclarations `
                -RecordSummary $null).Attention[0].Kind |
                Should-Be 'undeclared-profile'
        }
    }

    Describe 'declared-set report details' {
        It 'compares active profiles from snapshot entries' {
            $snapshot = New-Snapshot @()
            $snapshot.nrpt = @([ordered]@{ id = '{N}'
                    namespace = @('.a'); nameServers = @(); displayName = ''
                    comment                   = ''
                })
            $snapshot.profiles = @([ordered]@{ name = 'Public'; enabled = $true
                    defaultInboundAction     = 'NotConfigured'
                    disabledInterfaceAliases = @('NotConfigured')
                })
            $snapshot.activeProfiles = @([ordered]@{ name = 'Public'
                    enabled                               = $false
                    defaultInboundAction                  = 'Block'
                    disabledInterfaceAliases              = @()
                })
            $declaration = [pscustomobject]@{
                Deviations = @(); Accepted = @()
                Profiles        = @([ordered]@{ kind = 'profile'; name = 'Public'
                        enabled = $true
                    })
                Nrpt            = @([ordered]@{ kind = 'nrpt'; namespace = @('.a') })
                DynamicKeywords = @()
            }
            $report = Get-NRReport -Snapshot $snapshot -Declaration $declaration `
                -RecordSummary $null
            $report.Attention.Count | Should-Be 0
            $report.Summary.profileActiveDiff[0].Name | Should-Be 'Public'
            @($report.Summary.profileActiveDiff[0].Fields.Field) |
                Should-BeCollection @(
                    'enabled', 'defaultInboundAction', 'disabledInterfaceAliases')
            $report.Summary.profileActiveDiff[0].Fields[1].Persistent |
                Should-Be 'NotConfigured'
            $report.Summary.profileActiveDiff[0].Fields[1].Active |
                Should-Be 'Block'
            $report.Summary.profileActiveDiff[0].Fields[2].Active |
                Should-Be ''
            (Format-NRReport -Report $report).Contains((@(
                        'プロファイル実効値の差（ActiveStore）: Public'
                        '  enabled:'
                        '    PersistentStore（設定値）: True'
                        '    ActiveStore（実効値）: False'
                        '  defaultInboundAction:'
                        '    PersistentStore（設定値）: NotConfigured（未設定。実効値では既定値に解決される）'
                        '    ActiveStore（実効値）: Block'
                        '  disabledInterfaceAliases:'
                        '    PersistentStore（設定値）: NotConfigured（未設定。実効値では既定値に解決される）'
                        '    ActiveStore（実効値）: （空）'
                    ) -join "`n")) | Should-BeTrue
            $noProfiles = New-Snapshot @()
            $noProfiles.activeProfiles = $snapshot.activeProfiles
            (Get-NRReport -Snapshot $noProfiles -Declaration $declaration `
                -RecordSummary $null).Summary.profileActiveDiff.Count |
                Should-Be 0
        }
        It 'silences declared dynamic keywords in the summary' {
            $snapshot = New-Snapshot @()
            $snapshot.dynamicKeywords = @([ordered]@{ id = '{D}'; keyword = 'kw'
                    addresses = @('192.0.2.1'); autoResolve = $false
                })
            $declaration = [pscustomobject]@{
                Deviations = @(); Accepted = @(); Profiles = @(); Nrpt = @()
                DynamicKeywords = @([ordered]@{ kind = 'dynamicKeyword'
                        keyword = 'KW'; addresses = @('192.0.2.1')
                        autoResolve                  = $false
                    })
            }
            (Get-NRReport -Snapshot $snapshot -Declaration $declaration `
                -RecordSummary $null).Summary.dynamicUndeclared.Count |
                Should-Be 0
        }
    }

    Describe 'active profile diff absence' {
        It 'reports a single differing field' {
            $snapshot = New-Snapshot @()
            $snapshot.profiles = @([ordered]@{ name = 'Public'; enabled = $true })
            $snapshot.activeProfiles = @([ordered]@{ name = 'Public'; enabled = $false })
            $diff = @((Get-NRReport -Snapshot $snapshot `
                        -Declaration $script:noDeclarations `
                        -RecordSummary $null).Summary.profileActiveDiff)
            $diff.Count | Should-Be 1
            $diff[0].Fields.Count | Should-Be 1
            $diff[0].Fields[0].Field | Should-Be 'enabled'
        }
        It 'is empty when active matches or has no same-name profile' {
            $snapshot = New-Snapshot @()
            $snapshot.profiles = @([ordered]@{ name = 'Public'; enabled = $true })
            $snapshot.activeProfiles = @(
                [ordered]@{ name = 'Public'; enabled = $true }
                [ordered]@{ name = 'Private'; enabled = $false })
            (Get-NRReport -Snapshot $snapshot -Declaration $script:noDeclarations `
                -RecordSummary $null).Summary.profileActiveDiff.Count |
                Should-Be 0
        }
    }

    Describe 'active profile without same name' {
        It 'produces no diff line' {
            $snapshot = New-Snapshot @()
            $snapshot.profiles = @([ordered]@{ name = 'Public'; enabled = $true })
            $snapshot.activeProfiles = @(
                [ordered]@{ name = 'Private'; enabled = $false })
            (Get-NRReport -Snapshot $snapshot -Declaration $script:noDeclarations `
                -RecordSummary $null).Summary.profileActiveDiff.Count |
                Should-Be 0
        }
    }

    Describe 'report summary delta' {
        It 'summarizes outbound new, summary-class delta, and baseline change' {
            $rule = New-Record @{ name = 'Out1'; class = 'guid-program'
                disposition = 'report'; direction = 'Outbound'; deviation = $null
                templateKey = 'guid-program|Outbound|Allow|TCP|443|Any|Any|c:\\app.exe'
            }
            $snapshot = New-Snapshot @($rule)
            $snapshot.classCounts = [ordered]@{ capability = 5 }
            $snapshot.baselineHash = 'new'
            $snapshot.summaryClasses = @('capability')
            $snapshot.previousClassCounts = @{ capability = 3 }
            $snapshot.previousBaselineHash = 'old'
            $summary = [pscustomobject]@{ Templates = @{
                    $rule.templateKey = [pscustomobject]@{
                        FirstSeen = $snapshot.capturedAt
                    }
                }
            }
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:noDeclarations -RecordSummary $summary
            $report.Summary.delta.OutboundNew | Should-Be 1
            $report.Summary.delta.ClassDeltas['capability'] | Should-Be 2
            $report.Summary.delta.BaselineChanged | Should-BeTrue
            $text = Format-NRReport $report
            $text | Should-MatchString 'Outbound新規テンプレート: 1件'
            $text | Should-MatchString 'capability系の増減: 2件'
            $text | Should-MatchString 'ベースラインが前回captureから変わっています'
        }
        It 'claims no delta without a previous capture' {
            $snapshot = New-Snapshot @(New-Record)
            $snapshot.classCounts = [ordered]@{ capability = 5 }
            $snapshot.summaryClasses = @('capability')
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:noDeclarations -RecordSummary $null
            $report.Summary.delta.OutboundNew | Should-Be 0
            $report.Summary.delta.ClassDeltas.Count | Should-Be 0
            $report.Summary.delta.BaselineChanged | Should-BeFalse
        }
    }

    Describe 'report summary delta silence' {
        It 'omits delta lines and ignores inbound or ignored new templates' {
            $inbound = New-Record @{ name = 'In1'; class = 'guid-program'
                disposition = 'report'; direction = 'Inbound'; deviation = $null
                templateKey = 'in-key'
            }
            $ignored = New-Record @{ name = 'Out1'; class = 'capability'
                disposition = 'ignore'; direction = 'Outbound'; deviation = $null
                templateKey = 'out-key'
            }
            $snapshot = New-Snapshot @($inbound, $ignored)
            $summary = [pscustomobject]@{ Templates = @{
                    'in-key'  = [pscustomobject]@{ FirstSeen = $snapshot.capturedAt }
                    'out-key' = [pscustomobject]@{ FirstSeen = $snapshot.capturedAt }
                }
            }
            $report = Get-NRReport -Snapshot $snapshot `
                -Declaration $script:noDeclarations -RecordSummary $summary
            $report.Summary.delta.OutboundNew | Should-Be 0
            $text = Format-NRReport $report
            $text | Should-NotMatchString 'Outbound新規'
            $text | Should-NotMatchString 'capability系の増減'
            $text | Should-NotMatchString 'ベースラインが前回'
        }
    }

    Describe 'report summary-class delta values' {
        It 'shows summary-class delta of -1 and 1' {
            foreach ($pair in @(@(2, 3), @(4, 3), @(3, 3))) {
                $snapshot = New-Snapshot @(New-Record)
                $snapshot.classCounts = [ordered]@{ capability = $pair[0] }
                $snapshot.summaryClasses = @('capability')
                $snapshot.previousClassCounts = @{ capability = $pair[1] }
                $report = Get-NRReport -Snapshot $snapshot `
                    -Declaration $script:noDeclarations -RecordSummary $null
                if ($pair[0] -eq $pair[1]) {
                    Format-NRReport $report |
                        Should-NotMatchString 'capability系の増減'
                } else {
                    Format-NRReport $report |
                        Should-MatchString "capability系の増減: $($pair[0] - $pair[1])件"
                }
            }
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
}
