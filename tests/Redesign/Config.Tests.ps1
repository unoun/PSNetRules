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
