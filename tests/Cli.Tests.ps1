Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"

        function New-FakeCommand {
            $rule = [pscustomobject]@{
                Name = 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'; DisplayName = 'App'
                Group = '@{Contoso.App_1.0.0.0_x64__abcdefghijklmdefghijklm?ms-resource://x}'
                Enabled = 'True'; Direction = 'Outbound'; Action = 'Allow'
                Profile = 'Any'; Owner = 'S-1-5-18'
                PackageFamilyName = 'Contoso.App_abcdefghijklm'; InstanceID = 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'
            }
            $filter = {
                param($Kind, $Store)
                if ($Store -ne 'PersistentStore') { return }
                $base = @{ InstanceID = 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities' }
                switch ($Kind) {
                    'address' { [pscustomobject]($base + @{ LocalAddress = 'Any'; RemoteAddress = 'Any' }) }
                    'port' { [pscustomobject]($base + @{ Protocol = 'TCP'; LocalPort = 'Any'; RemotePort = 'Any' }) }
                    'application' { [pscustomobject]($base + @{ Program = 'Any'; Package = '' }) }
                    'service' { [pscustomobject]($base + @{ Service = 'Any' }) }
                    'interface' { [pscustomobject]($base + @{ InterfaceAlias = 'Any' }) }
                    'interfaceType' { [pscustomobject]($base + @{ InterfaceType = 'Any' }) }
                    'security' {
                        [pscustomobject]($base + @{ LocalUser = 'Any'; RemoteUser = 'Any'
                                RemoteMachine = 'Any'; Authentication = 'NotRequired'
                                Encryption = 'NotRequired'; OverrideBlockRules = $false
                            })
                    }
                }
            }
            @{
                Rules           = { param($Store) if ($Store -eq 'PersistentStore') { $rule } }.GetNewClosure()
                Filters         = $filter
                Profiles        = { }
                Nrpt            = { }
                DynamicKeywords = { }
                Packages        = {
                    [pscustomobject]@{ Name = 'Contoso.App'
                        PackageFamilyName   = 'Contoso.App_abcdefghijklm'
                        PackageFullName = 'Contoso.App_1.0.0.0_x64__abcdefghijklmdefghijklm'; Version = '1.0.0.0'
                    }
                }
                OsBuild         = { '26100' }
            }
        }
        $script:fake = New-FakeCommand
    }

    Describe 'public module surface' {
        It 'exports only the command entry point' {
            @((Get-Module PSNetRules).ExportedFunctions.Keys) |
                Should-BeCollection @('Invoke-NRCommand')
        }
    }

    Describe 'Invoke-NRCommand' {
        BeforeEach {
            $script:configDir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        }
        It 'init creates config dir and empty declarations, idempotently' {
            $result = Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir
            $result.ExitCode | Should-Be 0
            Test-Path -LiteralPath (Join-Path $script:configDir 'declarations.json') |
                Should-BeTrue
            Test-Path -LiteralPath (Join-Path $script:configDir 'policies.json') |
                Should-BeFalse
            (Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir).ExitCode |
                Should-Be 0
        }
        It 'capture then report, garbage, explain, search, validate, policy, backup' {
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir
            $capture = Invoke-NRCommand -Command 'capture' -ConfigDir $script:configDir `
                -InventoryCommand $script:fake
            $capture.ExitCode | Should-Be 0
            $capture.Output | Should-MatchString 'Captured 1 rules'
            $report = Invoke-NRCommand -Command 'report' -ConfigDir $script:configDir
            $report.ExitCode | Should-Be 0
            $report.Output | Should-MatchString 'Nothing needs attention'
            (Invoke-NRCommand -Command 'report' -ConfigDir $script:configDir -Json).Output |
                Should-MatchString '"ExitCode": 0'
            (Invoke-NRCommand -Command 'garbage' -ConfigDir $script:configDir).ExitCode |
                Should-Be 0
            (Invoke-NRCommand -Command 'garbage' -ConfigDir $script:configDir -Commands).Output |
                Should-Be ''
            $explain = Invoke-NRCommand -Command 'explain' -ConfigDir $script:configDir `
                -Name 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'
            $explain.ExitCode | Should-Be 0
            $explain.Output | Should-MatchString '"Found": true'
            (Invoke-NRCommand -Command 'explain' -ConfigDir $script:configDir `
                -Name 'Nope').ExitCode | Should-Be 1
            (Invoke-NRCommand -Command 'search' -ConfigDir $script:configDir `
                -Match 'direction=Outbound').Output |
                Should-MatchString 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'
            (Invoke-NRCommand -Command 'search' -ConfigDir $script:configDir `
                -Match 'direction=Inbound').Output | Should-Be 'No matching rules.'
            (Invoke-NRCommand -Command 'validate' -ConfigDir $script:configDir).Output |
                Should-Be 'Configuration is valid.'
            (Invoke-NRCommand -Command 'policy' -ConfigDir $script:configDir).Output |
                Should-Be 'No disposition or class changes.'
            $backup = Invoke-NRCommand -Command 'backup' -ConfigDir $script:configDir `
                -Name 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'
            $backup.Output | Should-MatchString 'Backed up 1 rules'
            (Invoke-NRCommand -Command 'backup' -ConfigDir $script:configDir -Garbage).Output |
                Should-MatchString 'Backed up 0 rules'
        }
        It 'errors before capture and on bad usage' {
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir
            { Invoke-NRCommand -Command 'report' -ConfigDir $script:configDir } |
                Should-Throw
            { Invoke-NRCommand -Command 'explain' -ConfigDir $script:configDir } |
                Should-Throw
            $unknown = Invoke-NRCommand -Command 'nosuch' -ConfigDir $script:configDir
            $unknown.ExitCode | Should-Be 2
            $unknown.Output | Should-MatchString "Unknown command 'nosuch'"
            $unknown.Output | Should-MatchString 'Usage: PSNetRules.ps1'
        }
        It 'validate reports invalid declarations with exit code 1' {
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir
            [ordered]@{
                deviations = @(@{ policy = 'nosuch'; name = 'A'; enabled = $true })
                accepted   = @()
            } | ConvertTo-Json | Set-Content `
                -LiteralPath (Join-Path $script:configDir 'declarations.json')
            $result = Invoke-NRCommand -Command 'validate' -ConfigDir $script:configDir
            $result.ExitCode | Should-Be 1
            $result.Output | Should-MatchString 'ERROR:'
            (Invoke-NRCommand -Command 'validate' -ConfigDir $script:configDir -Json).Output |
                Should-MatchString '"Valid": false'
        }
        It 'validate -Json includes settings errors and Valid false' {
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir
            '{"bogusSetting": 1}' | Set-Content `
                -LiteralPath (Join-Path $script:configDir 'settings.json')
            $result = Invoke-NRCommand -Command 'validate' -ConfigDir $script:configDir -Json
            $result.ExitCode | Should-Be 1
            $parsed = $result.Output | ConvertFrom-Json
            $parsed.Valid | Should-BeFalse
            @($parsed.Errors) | Should-ContainCollection "settings: unknown setting 'bogusSetting'"
        }
        It 'validate prints unreachable policy warnings' {
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir
            [ordered]@{
                dispositionOverrides = @(
                    @{ id = 'all'; match = @{}; disposition = 'report' }
                    @{ id = 'shadowed'; match = @{ direction = 'Inbound' }
                        disposition = 'ignore'
                    })
                disabledDefaultIds   = @()
            } | ConvertTo-Json -Depth 5 | Set-Content `
                -LiteralPath (Join-Path $script:configDir 'policies.json')
            $result = Invoke-NRCommand -Command 'validate' -ConfigDir $script:configDir
            $result.Output | Should-MatchString 'WARNING:.*shadowed'
        }
        It 'policy dry-run lists changes after a policy edit' {
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir
            $null = Invoke-NRCommand -Command 'capture' -ConfigDir $script:configDir `
                -InventoryCommand $script:fake
            [ordered]@{
                dispositionOverrides = @(@{ id = 'all'; match = @{}; disposition = 'report' })
                disabledDefaultIds   = @()
            } | ConvertTo-Json -Depth 5 | Set-Content `
                -LiteralPath (Join-Path $script:configDir 'policies.json')
            $result = Invoke-NRCommand -Command 'policy' -ConfigDir $script:configDir
            $result.Output | Should-MatchString 'ignore \(capability\) -> report \(all\); class capability -> capability'
            (Invoke-NRCommand -Command 'policy' -ConfigDir $script:configDir `
                -Json).Output | Should-MatchString '"ToPolicy": "all"'
        }
        It 'WhatIf capture writes nothing' {
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir
            $null = Invoke-NRCommand -Command 'capture' -ConfigDir $script:configDir `
                -InventoryCommand $script:fake -WhatIf
            Test-Path -LiteralPath (Join-Path $script:configDir 'snapshot.json') |
                Should-BeFalse
        }
    }

    Describe 'Invoke-NRCommand exact outputs' {
        BeforeEach {
            $script:configDir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir
            $null = Invoke-NRCommand -Command 'capture' -ConfigDir $script:configDir `
                -InventoryCommand $script:fake
        }
        It 'garbage with candidates exits 1 and emits commands and JSON' {
            $snapshotPath = Join-Path $script:configDir 'snapshot.json'
            $snapshot = Get-Content -LiteralPath $snapshotPath -Raw | ConvertFrom-Json -AsHashtable
            $copy = $snapshot.rules[0].Clone()
            $copy.name = 'Copy-Out-Allow-AllCapabilities'
            $snapshot.rules = @($snapshot.rules[0], $copy)
            $snapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $snapshotPath
            [ordered]@{ accepted = @(@{ templateKey = 'unrelated'; signal = 'exact-duplicate' }) } |
                ConvertTo-Json -Depth 4 | Set-Content `
                    -LiteralPath (Join-Path $script:configDir 'declarations.json')
            $result = Invoke-NRCommand -Command 'garbage' -ConfigDir $script:configDir
            $result.ExitCode | Should-Be 1
            $result.Output | Should-MatchString 'exact-duplicate'
            $result.Output | Should-MatchString 'Declare: \{"kind":"accepted"'
            $result.Output | Should-MatchString '"signal":"exact-duplicate"'
            $commands = (Invoke-NRCommand -Command 'garbage' `
                    -ConfigDir $script:configDir -Commands).Output
            $commands | Should-MatchString '# \[high\] exact-duplicate;'
            $commands | Should-NotMatchString 'Declare:'
            $commands | Should-MatchString (
                "Remove-NetFirewallRule -Name 'Copy-Out-Allow-AllCapabilities'")
            $garbageJson = (Invoke-NRCommand -Command 'garbage' `
                    -ConfigDir $script:configDir -Json).Output | ConvertFrom-Json
            $garbageJson[0].Signal | Should-Be 'exact-duplicate'
            $garbageJson[0].Declaration.signal | Should-Be 'exact-duplicate'
            (Invoke-NRCommand -Command 'backup' -ConfigDir $script:configDir -Garbage).Output |
                Should-MatchString 'Backed up 1 rules'
            [ordered]@{ accepted = @(@{
                        templateKey = $snapshot.rules[0].templateKey
                        signal      = 'exact-duplicate'
                    })
            } | ConvertTo-Json -Depth 4 | Set-Content `
                -LiteralPath (Join-Path $script:configDir 'declarations.json')
            (Invoke-NRCommand -Command 'garbage' -ConfigDir $script:configDir).ExitCode |
                Should-Be 0
            (Invoke-NRCommand -Command 'backup' -ConfigDir $script:configDir -Garbage).Output |
                Should-MatchString 'Backed up 0 rules'
            [ordered]@{ accepted = @(@{ templateKey = 'unrelated'; signal = 'exact-duplicate' }) } |
                ConvertTo-Json -Depth 4 | Set-Content `
                    -LiteralPath (Join-Path $script:configDir 'declarations.json')
            (Invoke-NRCommand -Command 'backup' -ConfigDir $script:configDir).Output |
                Should-MatchString 'Backed up 0 rules'
            (Invoke-NRCommand -Command 'garbage' -ConfigDir $script:configDir `
                -Match 'direction=Inbound').ExitCode | Should-Be 0
            (Invoke-NRCommand -Command 'garbage' -ConfigDir $script:configDir `
                -Match 'direction=Outbound').ExitCode | Should-Be 1
            (Invoke-NRCommand -Command 'backup' -ConfigDir $script:configDir `
                -Match 'direction=Outbound').Output |
                Should-MatchString 'Backed up 2 rules'
            (Invoke-NRCommand -Command 'backup' -ConfigDir $script:configDir `
                -Match 'direction=Inbound').Output |
                Should-MatchString 'Backed up 0 rules'
            $search = Invoke-NRCommand -Command 'search' -ConfigDir $script:configDir -Json
            $search.ExitCode | Should-Be 0
            $search.Output | Should-MatchString '"name": "Contoso'
            ($search.Output -split "`n").Count | Should-BeGreaterThan 2
        }
        It 'garbage reports every versionless duplicate instance for selection' {
            $snapshotPath = Join-Path $script:configDir 'snapshot.json'
            $snapshot = Get-Content -LiteralPath $snapshotPath -Raw | ConvertFrom-Json -AsHashtable
            $first = $snapshot.rules[0]
            $first.displayName = 'Microsoft 365 (Office)'
            $first.group = 'Microsoft 365 (Office)'
            $first.fields.Group = 'Microsoft 365 (Office)'
            $copy = $first.Clone()
            $copy.name = 'Contoso.App_abcdefghijklmS-1-5-21-1-2-3-1001-Out-Allow-AllCapabilities'
            $copy.displayName = 'Copilot'
            $copy.group = 'Copilot'
            $copy.fields = $first.fields.Clone()
            $copy.fields.Name = $copy.name
            $copy.fields.Group = 'Copilot'
            $snapshot.rules = @($first, $copy)
            $snapshot.appContainerMappings = @(@{
                    moniker = 'Contoso.App_abcdefghijklm'; displayName = 'Copilot'
                })
            $snapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $snapshotPath
            $result = Invoke-NRCommand -Command 'garbage' -ConfigDir $script:configDir
            $result.ExitCode | Should-Be 1
            @($result.Output -split "`n" | Where-Object {
                    $_ -like '[[]medium[]] superseded-version*' }).Count | Should-Be 2
            $result.Output | Should-NotMatchString 'Deletion candidate'
            $commands = (Invoke-NRCommand -Command 'garbage' `
                    -ConfigDir $script:configDir -Commands).Output
            $commands | Should-MatchString (
                '# \[medium\] superseded-version; 2 duplicate instances; choose 1 to keep')
            @($commands -split "`n" | Where-Object {
                    $_ -like '# Remove-NetFirewallRule*' }).Count | Should-Be 2
            @($commands -split "`n" | Where-Object {
                    $_ -like 'Remove-NetFirewallRule*' }).Count | Should-Be 0
            $matched = (Invoke-NRCommand -Command 'garbage' `
                    -ConfigDir $script:configDir -Commands `
                    -Match 'displayName~^Copilot$').Output
            $matched | Should-Be $commands
            $json = (Invoke-NRCommand -Command 'garbage' `
                    -ConfigDir $script:configDir -Json).Output | ConvertFrom-Json
            $json.Count | Should-Be 2
            @($json.Command | Select-Object -Unique) | Should-BeCollection @(@(
                    "# Remove-NetFirewallRule -Name 'Contoso.App_abcdefghijklm-Out-Allow-AllCapabilities'"
                    "# Remove-NetFirewallRule -Name 'Contoso.App_abcdefghijklmS-1-5-21-1-2-3-1001-Out-Allow-AllCapabilities'"
                ) -join "`n")
            (Invoke-NRCommand -Command 'backup' -ConfigDir $script:configDir -Garbage).Output |
                Should-MatchString 'Backed up 2 rules'
            foreach ($rule in $snapshot.rules) { $rule.garbage.deletion = 'reportOnly' }
            $snapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $snapshotPath
            (Invoke-NRCommand -Command 'garbage' `
                -ConfigDir $script:configDir -Commands).Output | Should-Be ''
            (Invoke-NRCommand -Command 'backup' -ConfigDir $script:configDir -Garbage).Output |
                Should-MatchString 'Backed up 2 rules'
        }
        It 'validate and policy and search exit codes and joined lines' {
            (Invoke-NRCommand -Command 'validate' -ConfigDir $script:configDir).ExitCode |
                Should-Be 0
            (Invoke-NRCommand -Command 'policy' -ConfigDir $script:configDir).ExitCode |
                Should-Be 0
            [ordered]@{
                deviations = @(
                    @{ policy = 'nosuch'; name = 'A'; enabled = $true }
                    @{ policy = 'alsono'; name = 'B'; enabled = $true })
                accepted   = @()
            } | ConvertTo-Json -Depth 5 | Set-Content `
                -LiteralPath (Join-Path $script:configDir 'declarations.json')
            $result = Invoke-NRCommand -Command 'validate' -ConfigDir $script:configDir
            $result.Output -is [string] | Should-BeTrue
            ($result.Output -split "`n").Count | Should-Be 2
        }
        It 'error messages are specific' {
            $empty = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $empty
            $message = try { Invoke-NRCommand -Command 'report' -ConfigDir $empty }
            catch { $_.Exception.Message }
            $message | Should-MatchString 'No snapshot yet'
            $message = try { Invoke-NRCommand -Command 'explain' -ConfigDir $script:configDir }
            catch { $_.Exception.Message }
            $message | Should-MatchString 'explain requires'
            # Inject a failing enumeration: without it, capture succeeds on a
            # real Windows machine and only throws where the cmdlets are
            # absent, which made this test environment-dependent.
            $failing = @{
                OsBuild = { '26100' }
                Rules   = { param($Store) throw 'enumeration failed' }
            }
            { Invoke-NRCommand -Command 'capture' -ConfigDir $script:configDir `
                    -InventoryCommand $failing } |
                Should-Throw '*enumeration failed*'
        }
        It 'capture works without declarations and records the hash with them' {
            $snapshot = Get-Content -LiteralPath (Join-Path $script:configDir 'snapshot.json') `
                -Raw | ConvertFrom-Json
            $snapshot.declarationHash.Length | Should-Be 64
            Remove-Item -LiteralPath (Join-Path $script:configDir 'declarations.json')
            (Invoke-NRCommand -Command 'capture' -ConfigDir $script:configDir `
                -InventoryCommand $script:fake).ExitCode | Should-Be 0
        }
        It 'init preserves existing declarations and WhatIf writes nothing' {
            $path = Join-Path $script:configDir 'declarations.json'
            Set-Content -LiteralPath $path -Value '{"deviations":[],"accepted":[],"keep":true}'
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir
            Get-Content -LiteralPath $path -Raw | Should-MatchString 'keep'
            $fresh = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $fresh -WhatIf
            Test-Path -LiteralPath $fresh | Should-BeFalse
        }
    }

    Describe 'Invoke-NRCommand joined lines and exit codes' {
        BeforeEach {
            $script:configDir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $script:configDir
            $null = Invoke-NRCommand -Command 'capture' -ConfigDir $script:configDir `
                -InventoryCommand $script:fake
            $snapshotPath = Join-Path $script:configDir 'snapshot.json'
            $snapshot = Get-Content -LiteralPath $snapshotPath -Raw | ConvertFrom-Json -AsHashtable
            $copy = $snapshot.rules[0].Clone()
            $copy.name = 'Other-Out-Allow-AllCapabilities'
            $snapshot.rules = @($snapshot.rules[0], $copy)
            $snapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $snapshotPath
        }
        It 'search joins multiple lines into one string' {
            $result = Invoke-NRCommand -Command 'search' -ConfigDir $script:configDir
            $result.ExitCode | Should-Be 0
            $result.Output -is [string] | Should-BeTrue
            ($result.Output -split "`n").Count | Should-Be 2
        }
        It 'policy joins multiple changes into one string' {
            [ordered]@{
                dispositionOverrides = @(@{ id = 'all'; match = @{}; disposition = 'report' })
                disabledDefaultIds   = @()
            } | ConvertTo-Json -Depth 5 | Set-Content `
                -LiteralPath (Join-Path $script:configDir 'policies.json')
            $result = Invoke-NRCommand -Command 'policy' -ConfigDir $script:configDir
            $result.Output -is [string] | Should-BeTrue
            ($result.Output -split "`n").Count | Should-Be 2
        }
        It 'backup exits 0' {
            (Invoke-NRCommand -Command 'backup' -ConfigDir $script:configDir).ExitCode |
                Should-Be 0
        }
    }

    Describe 'Invoke-NRCommand help' {
        It 'shows help without a command and for an unknown command' {
            $help = Invoke-NRCommand
            $help.ExitCode | Should-Be 0
            foreach ($command in 'init', 'capture', 'report', 'garbage', 'explain',
                'validate', 'policy', 'backup', 'search', 'declare') {
                $help.Output | Should-MatchString "  $command "
            }
            foreach ($option in '-ConfigDir', '-Json', '-WhatIf', '-Full',
                '-Commands', '-Match', '-Name', '-TemplateKey', '-Garbage',
                '-InputFile') {
                $help.Output | Should-MatchString ([regex]::Escape($option))
            }
            $unknown = Invoke-NRCommand -Command 'nosuch'
            $unknown.ExitCode | Should-Be 2
            $unknown.Output | Should-MatchString "Unknown command 'nosuch'"
            $unknown.Output | Should-MatchString '  declare '
        }
        It 'rejects options unrelated to the command' {
            { Invoke-NRCommand -Command 'report' -ConfigDir $TestDrive -Full } |
                Should-Throw "*Option -Full is not valid for command 'report'*"
            { Invoke-NRCommand -Command 'validate' -ConfigDir $TestDrive -WhatIf } |
                Should-Throw "*Option -WhatIf is not valid for command 'validate'*"
            { Invoke-NRCommand -Command 'report' -ConfigDir $TestDrive -InventoryCommand @{ x = 1 } } |
                Should-Throw "*Option -InventoryCommand is not valid for command 'report'*"
            { Invoke-NRCommand -Command 'init' -ConfigDir $TestDrive -Json } |
                Should-Throw "*Option -Json is not valid for command 'init'*"
        }
    }
    Describe 'Invoke-NRCommand locking' {
        It 'mutating commands fail while the lock is held, read-only do not' {
            $configDir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $configDir
            $null = Invoke-NRCommand -Command 'capture' -ConfigDir $configDir `
                -InventoryCommand $script:fake
            $ready = Join-Path $TestDrive 'lock-ready.txt'
            $holder = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -NoNewWindow `
                -ArgumentList @('-NoProfile', '-File',
                "$PSScriptRoot/Fixtures/Hold-Lock.ps1",
                '-LockPath', (Join-Path $configDir '.lock'),
                '-ReadyPath', $ready)
            foreach ($attempt in 1..50) {
                if (Test-Path -LiteralPath $ready) { break }
                Start-Sleep -Milliseconds 100
            }
            try {
                { Invoke-NRCommand -Command 'capture' -ConfigDir $configDir `
                        -InventoryCommand $script:fake } | Should-Throw '*locked*'
                { Invoke-NRCommand -Command 'backup' -ConfigDir $configDir } |
                    Should-Throw '*locked*'
                (Invoke-NRCommand -Command 'report' -ConfigDir $configDir).ExitCode |
                    Should-Be 0
            } finally {
                Set-Content -LiteralPath "$ready.release" -Value 'go'
                $holder | Wait-Process -Timeout 15 -ErrorAction SilentlyContinue
            }
            (Invoke-NRCommand -Command 'backup' -ConfigDir $configDir).ExitCode |
                Should-Be 0
        }
    }

    Describe 'declare command' {
        It 'merges declaration JSON and report -Json declarations round-trip' {
            $configDir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $configDir
            $result = Invoke-NRCommand -Command 'declare' -ConfigDir $configDir `
                -DeclarationInput '{"kind":"nrpt","namespace":[".example.invalid"],"nameServers":["0.0.0.0"]}'
            $result.ExitCode | Should-Be 0
            $result.Output | Should-MatchString 'Added nrpt'
            $file = Join-Path $TestDrive 'declaration.json'
            '{"kind":"accepted","templateKey":"k1","signal":"inbound-allow"}' | Set-Content $file
            (Invoke-NRCommand -Command 'declare' -ConfigDir $configDir `
                -InputFile $file).Output | Should-MatchString 'Added accepted'
            (Invoke-NRCommand -Command 'validate' -ConfigDir $configDir).ExitCode |
                Should-Be 0
        }
        It 'bulk-declares garbage declarations filtered by signal' {
            $configDir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $configDir
            $null = Invoke-NRCommand -Command 'capture' -ConfigDir $configDir `
                -InventoryCommand $script:fake
            $snapshotPath = Join-Path $configDir 'snapshot.json'
            $snapshot = Get-Content -LiteralPath $snapshotPath -Raw |
                ConvertFrom-Json -AsHashtable
            $rules = foreach ($index in 1..2) {
                $rule = $snapshot.rules[0].Clone()
                $rule.name = "Example-Service-$index"
                $rule.class = 'inbox'; $rule.templateKey = "t-service-$index"
                $rule.service = 'GoneService'
                $rule.garbage = @{ deletion = 'reportOnly'; checks = @('serviceExists') }
                $rule.fields = [ordered]@{ Name = $rule.name; Protocol = "P$index" }
                $rule
            }
            $snapshot.rules = @($rules)
            $snapshot.services = @('OtherService')
            $snapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $snapshotPath
            $garbage = (Invoke-NRCommand -Command 'garbage' -ConfigDir $configDir -Json).Output |
                ConvertFrom-Json
            $declarations = @($garbage |
                    Where-Object { $_.Signal -eq 'service-missing' } |
                    ForEach-Object { $_.Declaration })
            $declarations.Count | Should-Be 2
            $input = ConvertTo-Json -InputObject $declarations -Depth 4
            $whatIf = Invoke-NRCommand -Command 'declare' -ConfigDir $configDir `
                -DeclarationInput $input -WhatIf
            @($whatIf.Output -split "`n" |
                    Where-Object { $_ -match 'Added accepted' }).Count | Should-Be 2
            (Get-Content -LiteralPath (Join-Path $configDir 'declarations.json') -Raw) |
                Should-NotMatchString 't-service'
            $null = Invoke-NRCommand -Command 'declare' -ConfigDir $configDir `
                -DeclarationInput $input
            (Invoke-NRCommand -Command 'garbage' -ConfigDir $configDir).ExitCode |
                Should-Be 0
        }
        It 'accepts report -Json output as declare input' {
            $configDir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $configDir
            $reportJson = '{"Attention":[{"Kind":"undeclared-nrpt",' +
            '"Name":".example.invalid","Detail":"d","Snippet":"",' +
            '"Command":"","Declaration":{"kind":"nrpt",' +
            '"namespace":[".example.invalid"],"nameServers":["0.0.0.0"]}}],' +
            '"Summary":{},"ExitCode":1}'
            $whatIf = Invoke-NRCommand -Command 'declare' `
                -ConfigDir $configDir -DeclarationInput $reportJson -WhatIf
            $whatIf.Output | Should-MatchString 'Added nrpt'
            (Get-Content -LiteralPath (Join-Path $configDir 'declarations.json') `
                -Raw) | Should-NotMatchString 'example\.invalid'
            $result = Invoke-NRCommand -Command 'declare' `
                -ConfigDir $configDir -DeclarationInput $reportJson
            $result.ExitCode | Should-Be 0
            $result.Output | Should-MatchString 'Added nrpt'
            (Get-Content -LiteralPath (Join-Path $configDir 'declarations.json') `
                -Raw) | Should-MatchString 'example\.invalid'
        }
    }

    Describe 'declare stdin' {
        It 'reads declaration JSON from stdin' {
            $configDir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            $null = Invoke-NRCommand -Command 'init' -ConfigDir $configDir
            $runner = Join-Path $TestDrive 'declare-stdin.ps1'
            $module = Join-Path $PSScriptRoot '../src/PSNetRules.psm1'
            @"
Import-Module '$module' -Force -DisableNameChecking
`$result = Invoke-NRCommand -Command 'declare' -ConfigDir '$configDir'
Write-Output `$result.Output
exit `$result.ExitCode
"@ | Set-Content $runner
            $output = '{"kind":"accepted","templateKey":"stdin-key","signal":"inbound-allow"}' |
                & (Get-Process -Id $PID).Path -NoProfile -File $runner
            $LASTEXITCODE | Should-Be 0
            $output | Should-MatchString 'Added accepted'
        }
    }
}
