BeforeAll {
    Import-Module "$PSScriptRoot/../../src/Redesign/PSNetRules.Config.psm1" -Force -DisableNameChecking
}

Describe 'Resolve-NRConfigDir' {
    It 'prefers the explicit directory' {
        $environment = @{ XDG_CONFIG_HOME = '/xdg'; APPDATA = '/appdata' }
        Resolve-NRConfigDir -ConfigDir '/explicit' -Environment $environment |
            Should-Be '/explicit'
    }
    It 'expands a relative explicit directory to a full path' {
        Resolve-NRConfigDir -ConfigDir 'relative-dir' -Environment @{} |
            Should-Be ([System.IO.Path]::GetFullPath('relative-dir'))
    }
    It 'uses XDG_CONFIG_HOME before APPDATA' {
        $environment = @{ XDG_CONFIG_HOME = '/xdg'; APPDATA = '/appdata' }
        Resolve-NRConfigDir -Environment $environment |
            Should-Be (Join-Path '/xdg' 'PSNetRules')
    }
    It 'falls back to APPDATA' {
        Resolve-NRConfigDir -Environment @{ APPDATA = '/appdata' } |
            Should-Be (Join-Path '/appdata' 'PSNetRules')
    }
    It 'ignores relative base paths' {
        $environment = @{ XDG_CONFIG_HOME = 'relative'; APPDATA = '/appdata' }
        Resolve-NRConfigDir -Environment $environment |
            Should-Be (Join-Path '/appdata' 'PSNetRules')
    }
    It 'throws when nothing resolves' {
        { Resolve-NRConfigDir -Environment @{} } | Should-Throw '*Cannot resolve*'
        { Resolve-NRConfigDir -Environment @{ XDG_CONFIG_HOME = ''; APPDATA = $null } } |
            Should-Throw '*Cannot resolve*'
    }
}

Describe 'Get-NRConfigPath' {
    It 'returns the fixed file layout under the config directory' {
        $paths = Get-NRConfigPath -ConfigDir '/config'
        $paths.ConfigDir | Should-Be '/config'
        $paths.Policies | Should-Be (Join-Path '/config' 'policies.json')
        $paths.Declarations | Should-Be (Join-Path '/config' 'declarations.json')
        $paths.Records | Should-Be (Join-Path '/config' 'records.jsonl')
        $paths.Snapshot | Should-Be (Join-Path '/config' 'snapshot.json')
        $paths.BackupDir | Should-Be (Join-Path '/config' 'backups')
    }
}

Describe 'Enter-NRConfigLock' {
    It 'excludes another process and names the holder' {
        $path = Join-Path $TestDrive 'config/.lock'
        $ready = Join-Path $TestDrive 'ready.txt'
        $pwsh = (Get-Process -Id $PID).Path
        $holder = Start-Process -FilePath $pwsh -PassThru -ArgumentList @(
            '-NoProfile', '-File', "$PSScriptRoot/../Fixtures/Hold-Lock.ps1",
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
        }
        finally {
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
