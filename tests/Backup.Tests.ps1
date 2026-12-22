Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"
        $script:now = [DateTimeOffset]::Parse('2026-12-19T12:00:00+09:00')
        function New-File {
            param([string] $Name, [double] $AgeDays)
            [pscustomobject]@{
                Name          = $Name
                FullName      = "/backups/$Name"
                LastWriteTime = $script:now.AddDays(-$AgeDays).DateTime
            }
        }
    }

    Describe 'Select-NRBackupRule' {
        It 'selects by name, template, and garbage set' {
            $snapshot = @{ rules = @(
                    @{ name = 'A'; templateKey = 't1' }
                    @{ name = 'B'; templateKey = 't2' }
                    @{ name = 'C'; templateKey = 't3' }
                    @{ name = 'D'; templateKey = 't4' }
                )
            }
            $selected = @(Select-NRBackupRule -Snapshot $snapshot -Name @('A') `
                    -TemplateKey 't2' -GarbageName @('C'))
            @($selected.name) | Should-BeCollection @('A', 'B', 'C')
            @(Select-NRBackupRule -Snapshot $snapshot).Count | Should-Be 0
        }
        It 'selects by predicate as a union with other selectors' {
            $snapshot = @{ rules = @(
                    @{ name = 'A'; templateKey = 't1'; direction = 'Inbound'
                        program = 'C:\\Dropbox\\app.exe'; enabled = $true
                    }
                    @{ name = 'B'; templateKey = 't2'; direction = 'Outbound'
                        program = 'C:\\Dropbox\\app.exe'; enabled = $true
                    }
                    @{ name = 'C'; templateKey = 't3'; direction = 'Inbound'
                        program = 'C:\\Other\\app.exe'; enabled = $true
                    }
                )
            }
            $match = @{ direction = 'Inbound'; programRegex = 'Dropbox' }
            @((Select-NRBackupRule -Snapshot $snapshot -Match $match).name) |
                Should-BeCollection @('A')
            @((Select-NRBackupRule -Snapshot $snapshot `
                        -Match @{ direction = 'Outbound' }).name) |
                Should-BeCollection @('B')
            @((Select-NRBackupRule -Snapshot $snapshot -Name @('B') `
                        -Match $match).name) | Should-BeCollection @('A', 'B')
            @(Select-NRBackupRule -Snapshot $snapshot -Match @{}).Count |
                Should-Be 0
        }
    }

    Describe 'Export-NRBackup' {
        It 'writes timestamped JSON and honors WhatIf' {
            $dir = Join-Path $TestDrive 'backups'
            $path = Export-NRBackup -BackupDir $dir -Rule @(@{ name = 'A' }) -Now $script:now
            $path | Should-MatchString 'backup-20261219-120000\.json$'
            $parsed = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            $parsed.schemaVersion | Should-Be 1
            $parsed.rules[0].name |
                Should-Be 'A'
            $whatIfPath = Export-NRBackup -BackupDir $dir -Rule @() `
                -Now $script:now.AddSeconds(1) -WhatIf
            Test-Path -LiteralPath $whatIfPath | Should-BeFalse
        }
    }

    Describe 'Get-NRBackupRetention' {
        It 'removes old files beyond minKeep' {
            $files = @(
                New-File 'backup-20261219-120000.json' 0
                New-File 'backup-20260101-120000.json' 200
                New-File 'backup-20250101-120000.json' 300
            )
            $remove = @(Get-NRBackupRetention -File $files -Now $script:now `
                    -RetentionDays 90 -MinKeep 1)
            @($remove.Name) | Should-BeCollection @(
                'backup-20260101-120000.json', 'backup-20250101-120000.json')
        }
        It 'minKeep overrides age and count' {
            $files = @(
                New-File 'backup-20250101-120000.json' 300
                New-File 'backup-20240101-120000.json' 600
            )
            @(Get-NRBackupRetention -File $files -Now $script:now `
                    -RetentionDays 90 -MaxCount 1 -MinKeep 2).Count | Should-Be 0
        }
        It 'maxCount removes beyond the limit, zero means unlimited' {
            $files = @(
                New-File 'backup-20261219-120000.json' 0
                New-File 'backup-20261218-120000.json' 1
                New-File 'backup-20261217-120000.json' 2
            )
            @(Get-NRBackupRetention -File $files -Now $script:now `
                    -RetentionDays 0 -MaxCount 2 -MinKeep 0).Count | Should-Be 1
            @(Get-NRBackupRetention -File $files -Now $script:now `
                    -RetentionDays 0 -MaxCount 0 -MinKeep 0).Count | Should-Be 0
        }
        It 'never touches renamed files' {
            $files = @(New-File 'keep-forever.json' 1000)
            @(Get-NRBackupRetention -File $files -Now $script:now `
                    -RetentionDays 90 -MinKeep 0).Count | Should-Be 0
        }
        It 'keeps files exactly at the age limit' {
            $utcNow = [DateTimeOffset]::Parse('2026-12-19T12:00:00Z')
            $files = @([pscustomobject]@{
                    Name = 'backup-20260920-120000.json'; FullName = '/x'
                    LastWriteTime = $utcNow.AddDays(-90).UtcDateTime
                })
            @(Get-NRBackupRetention -File $files -Now $utcNow `
                    -RetentionDays 90 -MinKeep 0).Count | Should-Be 0
        }
    }

    Describe 'Invoke-NRBackupRetention' {
        It 'removes expired files, reports names, honors WhatIf' {
            $dir = Join-Path $TestDrive 'retention'
            $null = New-Item -ItemType Directory -Path $dir -Force
            $old = Join-Path $dir 'backup-20250101-120000.json'
            $renamed = Join-Path $dir 'keep.json'
            Set-Content -LiteralPath $old -Value '{}'
            Set-Content -LiteralPath $renamed -Value '{}'
            (Get-Item -LiteralPath $old).LastWriteTime = $script:now.AddDays(-300).DateTime
            $settings = [pscustomobject]@{ BackupRetentionDays = 90
                BackupMaxCount = 0; BackupMinKeep = 0
            }
            $reported = @(Invoke-NRBackupRetention -BackupDir $dir -Now $script:now `
                    -Settings $settings -WhatIf)
            $reported | Should-BeCollection @('backup-20250101-120000.json')
            Test-Path -LiteralPath $old | Should-BeTrue
            $reported = @(Invoke-NRBackupRetention -BackupDir $dir -Now $script:now `
                    -Settings $settings)
            $reported.Count | Should-Be 1
            Test-Path -LiteralPath $old | Should-BeFalse
            Test-Path -LiteralPath $renamed | Should-BeTrue
        }
        It 'does nothing when the directory is absent' {
            $settings = [pscustomobject]@{ BackupRetentionDays = 90
                BackupMaxCount = 0; BackupMinKeep = 0
            }
            @(Invoke-NRBackupRetention -BackupDir (Join-Path $TestDrive 'absent') `
                    -Settings $settings -ErrorAction Stop).Count | Should-Be 0
        }
    }

    Describe 'Get-NRBackupRetention boundaries' {
        It 'retentionDays 1 and maxCount 1 are active limits' {
            $files = @(
                New-File 'backup-20261219-120000.json' 0
                New-File 'backup-20261217-120000.json' 100
            )
            @(Get-NRBackupRetention -File $files -Now $script:now `
                    -RetentionDays 1 -MinKeep 0).Count | Should-Be 1
            @(Get-NRBackupRetention -File $files -Now $script:now `
                    -RetentionDays 0 -MaxCount 1 -MinKeep 0).Count | Should-Be 1
            @(Get-NRBackupRetention -File $files -Now $script:now `
                    -RetentionDays 0 -MaxCount 0 -MinKeep 0).Count | Should-Be 0
        }
    }
}
