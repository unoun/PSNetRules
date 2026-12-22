Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"
        # Absolute on both Linux and Windows: '/xdg' is drive-relative on
        # Windows and Resolve-NRConfigDir rightly rejects it there, so the
        # tests build their bases under the temp path instead.
        $script:explicitDir = Join-Path ([System.IO.Path]::GetTempPath()) 'nr-explicit'
        $script:xdgDir = Join-Path ([System.IO.Path]::GetTempPath()) 'nr-xdg'
        $script:appdataDir = Join-Path ([System.IO.Path]::GetTempPath()) 'nr-appdata'
    }

    Describe 'Resolve-NRConfigDir' {
        It 'prefers the explicit directory' {
            $environment = @{ XDG_CONFIG_HOME = $script:xdgDir
                APPDATA                       = $script:appdataDir
            }
            Resolve-NRConfigDir -ConfigDir $script:explicitDir `
                -Environment $environment | Should-Be $script:explicitDir
        }
        It 'expands a relative explicit directory to a full path' {
            Resolve-NRConfigDir -ConfigDir 'relative-dir' -Environment @{} |
                Should-Be ([System.IO.Path]::GetFullPath('relative-dir'))
        }
        It 'uses XDG_CONFIG_HOME before APPDATA' {
            $environment = @{ XDG_CONFIG_HOME = $script:xdgDir
                APPDATA                       = $script:appdataDir
            }
            Resolve-NRConfigDir -Environment $environment |
                Should-Be (Join-Path $script:xdgDir 'PSNetRules')
        }
        It 'falls back to APPDATA' {
            Resolve-NRConfigDir -Environment @{ APPDATA = $script:appdataDir } |
                Should-Be (Join-Path $script:appdataDir 'PSNetRules')
        }
        It 'ignores relative and drive-relative base paths' {
            $environment = @{ XDG_CONFIG_HOME = 'relative'
                APPDATA                       = $script:appdataDir
            }
            Resolve-NRConfigDir -Environment $environment |
                Should-Be (Join-Path $script:appdataDir 'PSNetRules')
            # '\xdg' and '/xdg' are rooted but not fully qualified on
            # Windows; neither may silently pick the current drive.
            foreach ($driveRelative in '\xdg', '/xdg') {
                $environment = @{ XDG_CONFIG_HOME = $driveRelative
                    APPDATA                       = $script:appdataDir
                }
                $resolved = Resolve-NRConfigDir -Environment $environment
                if ($IsWindows) {
                    $resolved | Should-Be (Join-Path $script:appdataDir 'PSNetRules')
                } else {
                    # On Linux '/xdg' is fully qualified and wins; '\xdg' is a
                    # relative name with a backslash in it and is ignored.
                    $expected = if ($driveRelative -eq '/xdg') {
                        Join-Path '/xdg' 'PSNetRules'
                    } else { Join-Path $script:appdataDir 'PSNetRules' }
                    $resolved | Should-Be $expected
                }
            }
        }
        It 'throws when nothing resolves' {
            { Resolve-NRConfigDir -Environment @{} } | Should-Throw '*Cannot resolve*'
            { Resolve-NRConfigDir -Environment @{ XDG_CONFIG_HOME = ''; APPDATA = $null } } |
                Should-Throw '*Cannot resolve*'
        }
    }

    Describe 'Get-NRConfigPath' {
        It 'returns the fixed file layout under the config directory' {
            $configDir = Join-Path ([System.IO.Path]::GetTempPath()) 'nr-config'
            $paths = Get-NRConfigPath -ConfigDir $configDir
            $paths.ConfigDir | Should-Be $configDir
            $paths.Policies | Should-Be (Join-Path $configDir 'policies.json')
            $paths.Declarations |
                Should-Be (Join-Path $configDir 'declarations.json')
            $paths.Records | Should-Be (Join-Path $configDir 'records.jsonl')
            $paths.Snapshot | Should-Be (Join-Path $configDir 'snapshot.json')
            $paths.BackupDir | Should-Be (Join-Path $configDir 'backups')
        }
    }

    Describe 'Enter-NRConfigLock' {
        It 'excludes another process and names the holder' {
            $path = Join-Path $TestDrive 'config/.lock'
            $ready = Join-Path $TestDrive 'ready.txt'
            $pwsh = (Get-Process -Id $PID).Path
            $holder = Start-Process -FilePath $pwsh -PassThru -NoNewWindow -ArgumentList @(
                '-NoProfile', '-File', "$PSScriptRoot/Fixtures/Hold-Lock.ps1",
                '-LockPath', $path, '-ReadyPath', $ready)
            try {
                foreach ($attempt in 1..50) {
                    if (Test-Path -LiteralPath $ready) { break }
                    Start-Sleep -Milliseconds 100
                }
                Test-Path -LiteralPath $ready | Should-BeTrue
                $message = try { Enter-NRConfigLock -Path $path }
                catch { $_.Exception.Message }
                $message | Should-MatchString 'locked by another'
                $message | Should-MatchString "pid=$($holder.Id)"
                Remove-Item -LiteralPath "$path.info" -Force
                $unknown = try { Enter-NRConfigLock -Path $path }
                catch { $_.Exception.Message }
                $unknown | Should-MatchString 'holder unknown'
            } finally {
                Set-Content -LiteralPath "$ready.release" -Value 'go'
                $holder | Wait-Process -Timeout 15 -ErrorAction SilentlyContinue
            }
            $again = Enter-NRConfigLock -Path $path
            $again.Dispose()
        }
    }

    Describe 'Write-NRAtomicFile' {
        It 'writes and replaces content without leaving temp files' {
            $path = Join-Path $TestDrive 'sub/file.json'
            Write-NRAtomicFile -Path $path -Content '{"a":1}'
            Get-Content -LiteralPath $path -Raw | Should-Be '{"a":1}'
            Write-NRAtomicFile -Path $path -Content '{"a":2}'
            Get-Content -LiteralPath $path -Raw | Should-Be '{"a":2}'
            @(Get-ChildItem -LiteralPath (Split-Path -Parent $path) -File).Count |
                Should-Be 1
        }
        It 'honors WhatIf' {
            $path = Join-Path $TestDrive 'whatif/file.json'
            Write-NRAtomicFile -Path $path -Content 'x' -WhatIf
            Test-Path -LiteralPath $path | Should-BeFalse
        }
    }

    Describe 'atomic write encoding' {
        It 'writes UTF-8 without BOM' {
            $path = Join-Path $TestDrive 'nobom.txt'
            Write-NRAtomicFile -Path $path -Content 'abc'
            $bytes = [System.IO.File]::ReadAllBytes($path)
            $bytes[0] | Should-Be 97
        }
    }

    Describe 'Read-NRJsonFile' {
        It 'reads JSON as hashtables' {
            $path = Join-Path $TestDrive 'data.json'
            '{"a": {"b": 1}}' | Set-Content -LiteralPath $path
            (Read-NRJsonFile -Path $path)['a']['b'] | Should-Be 1
        }
        It 'returns null for a missing optional file and throws otherwise' {
            $path = Join-Path $TestDrive 'absent.json'
            Read-NRJsonFile -Path $path -Optional | Should-BeNull
            { Read-NRJsonFile -Path $path } | Should-Throw
        }
    }

    Describe 'Read-NRSettingsFile' {
        It 'defaults the compaction threshold to 8 MiB' {
            $settings = Read-NRSettingsFile -Path (Join-Path $TestDrive 'absent.json')
            $settings.RecordsCompactionThresholdBytes | Should-Be 8388608
            $settings.Errors.Count | Should-Be 0
        }
        It 'reads an override, including 0 to disable' {
            $path = Join-Path $TestDrive 'settings.json'
            '{"recordsCompactionThresholdBytes": 1024}' | Set-Content -LiteralPath $path
            (Read-NRSettingsFile -Path $path).RecordsCompactionThresholdBytes |
                Should-Be 1024
            '{"recordsCompactionThresholdBytes": 0}' | Set-Content -LiteralPath $path
            (Read-NRSettingsFile -Path $path).RecordsCompactionThresholdBytes |
                Should-Be 0
        }
        It 'reports unknown keys and invalid values' {
            $path = Join-Path $TestDrive 'settings-bad.json'
            '{"nope": 1}' | Set-Content -LiteralPath $path
            (Read-NRSettingsFile -Path $path).Errors[0] |
                Should-MatchString "unknown setting 'nope'"
            '{"recordsCompactionThresholdBytes": -1}' | Set-Content -LiteralPath $path
            (Read-NRSettingsFile -Path $path).Errors.Count | Should-Be 1
            '{"recordsCompactionThresholdBytes": 1.5}' | Set-Content -LiteralPath $path
            (Read-NRSettingsFile -Path $path).Errors.Count | Should-Be 1
            '{"recordsCompactionThresholdBytes": "1024"}' |
                Set-Content -LiteralPath $path
            (Read-NRSettingsFile -Path $path).Errors.Count | Should-Be 1
        }
    }

    Describe 'backup and full-check settings' {
        It 'defaults and overrides every setting' {
            $path = Join-Path $TestDrive 'settings-all.json'
            $defaults = Read-NRSettingsFile -Path (Join-Path $TestDrive 'absent2.json')
            $defaults.BackupRetentionDays | Should-Be 90
            $defaults.BackupMaxCount | Should-Be 0
            $defaults.BackupMinKeep | Should-Be 10
            $defaults.FullCheckIntervalDays | Should-Be 30
            '{"backupRetentionDays": 0, "backupMaxCount": 5, "backupMinKeep": 2, "fullCheckIntervalDays": 7}' |
                Set-Content -LiteralPath $path
            $settings = Read-NRSettingsFile -Path $path
            $settings.BackupRetentionDays | Should-Be 0
            $settings.BackupMaxCount | Should-Be 5
            $settings.BackupMinKeep | Should-Be 2
            $settings.FullCheckIntervalDays | Should-Be 7
            '{"backupMinKeep": -1}' | Set-Content -LiteralPath $path
            (Read-NRSettingsFile -Path $path).Errors.Count | Should-Be 1
        }
    }
}
