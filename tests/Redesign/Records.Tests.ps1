BeforeAll {
    Import-Module "$PSScriptRoot/../../src/Redesign/PSNetRules.Records.psm1" -Force -DisableNameChecking
}

Describe 'Add-NRRecord and Read-NRRecord' {
    It 'round-trips capture records' {
        $path = Join-Path $TestDrive 'records.jsonl'
        Add-NRRecord -Path $path -Record @{
            type = 'capture'; timestamp = '2026-12-19T00:00:00+09:00'
            osBuild = '26100'; fullCheck = $true; templates = @()
        }
        $records = @(Read-NRRecord -Path $path)
        $records.Count | Should-Be 1
        $records[0].schemaVersion | Should-Be 1
        $records[0].osBuild | Should-Be '26100'
        $records[0].fullCheck | Should-BeTrue
    }
    It 'skips unknown record types and blank lines' {
        $path = Join-Path $TestDrive 'records2.jsonl'
        Add-NRRecord -Path $path -Record @{ type = 'future-kind'; timestamp = 'x' }
        Add-Content -LiteralPath $path -Value ''
        Add-NRRecord -Path $path -Record @{
            type = 'capture'; timestamp = '2026-12-20T00:00:00+09:00'
            osBuild = '26100'; fullCheck = $false; templates = @()
        }
        @(Read-NRRecord -Path $path).Count | Should-Be 1
    }
    It 'returns nothing for a missing file' {
        @(Read-NRRecord -Path (Join-Path $TestDrive 'absent.jsonl')).Count | Should-Be 0
    }
    It 'serializes records nested eight levels deep' {
        $path = Join-Path $TestDrive 'deep.jsonl'
        Add-NRRecord -Path $path -Record @{
            type = 'capture'
            templates = @(@{ key = 'a'; meta = @{ a = @{ b = @{ c = @{ d = @{ e = @{ f = 'deep' } } } } } } })
        }
        $records = @(Read-NRRecord -Path $path)
        $records[0].templates[0].meta.a.b.c.d.e.f | Should-Be 'deep'
    }
    It 'honors -WhatIf' {
        $path = Join-Path $TestDrive 'whatif.jsonl'
        Add-NRRecord -Path $path -Record @{ type = 'capture' } -WhatIf
        Test-Path -LiteralPath $path | Should-BeFalse
    }
}

Describe 'Get-NRRecordSummary' {
    It 'derives first-seen, last-seen, and last full check' {
        $records = @(
            [pscustomobject]@{
                timestamp = '2026-12-01T00:00:00+09:00'; osBuild = '26100'; fullCheck = $true
                templates = @(
                    [pscustomobject]@{ key = 'a'; class = 'inbox'; count = 1 }
                    [pscustomobject]@{ key = 'b'; class = 'capability'; count = 2 }
                )
            }
            [pscustomobject]@{
                timestamp = '2026-12-19T00:00:00+09:00'; osBuild = '26200'; fullCheck = $false
                templates = @(
                    [pscustomobject]@{ key = 'a'; class = 'inbox'; count = 3 }
                )
            }
        )
        $summary = Get-NRRecordSummary -Record $records
        $summary.LastFullCheck | Should-Be '2026-12-01T00:00:00+09:00'
        $summary.LastOsBuild | Should-Be '26200'
        $summary.Templates['a'].FirstSeen | Should-Be '2026-12-01T00:00:00+09:00'
        $summary.Templates['a'].LastSeen | Should-Be '2026-12-19T00:00:00+09:00'
        $summary.Templates['a'].Count | Should-Be 3
        $summary.Templates['b'].LastSeen | Should-Be '2026-12-01T00:00:00+09:00'
        $summary.Templates['b'].Count | Should-Be 2
    }
    It 'carries the last hashes, keeping earlier ones when a record omits them' {
        $records = @(
            [pscustomobject]@{
                timestamp = '2026-12-01T00:00:00+09:00'; osBuild = '26100'; fullCheck = $true
                policyHash = 'policy-1'; declarationHash = 'decl-1'; baselineHash = 'base-1'
                templates = @()
            }
            [pscustomobject]@{
                timestamp = '2026-12-19T00:00:00+09:00'; osBuild = '26100'; fullCheck = $false
                policyHash = 'policy-2'
                templates = @()
            }
        )
        $summary = Get-NRRecordSummary -Record $records
        $summary.LastPolicyHash | Should-Be 'policy-2'
        $summary.LastDeclarationHash | Should-Be 'decl-1'
        $summary.LastBaselineHash | Should-Be 'base-1'
        $summary.LastTimestamp | Should-Be '2026-12-19T00:00:00+09:00'
    }
    It 'handles no records' {
        $summary = Get-NRRecordSummary -Record @()
        $summary.Templates.Count | Should-Be 0
        $summary.LastFullCheck | Should-BeNull
        $summary.LastOsBuild | Should-BeNull
    }
}

Describe 'external keys in summary' {
    It 'tracks last external keys' {
        $record = [pscustomobject]@{
            type = 'capture'; timestamp = '2026-12-19T12:00:00+09:00'
            osBuild = '26100'; fullCheck = $false; templates = @()
            externalKeys = @('GroupPolicy||GPO|Inbound')
        }
        (Get-NRRecordSummary -Record @($record)).LastExternalKeys |
            Should-BeCollection @('GroupPolicy||GPO|Inbound')
    }
    It 'treats old externalNames-only records as unknown' {
        # Records written before externalKeys existed cannot support
        # key-based comparison; $null makes report treat the next
        # capture as a first capture instead of flagging everything.
        $record = [pscustomobject]@{
            type = 'capture'; timestamp = '2026-12-19T12:00:00+09:00'
            osBuild = '26100'; fullCheck = $false; templates = @()
            externalNames = @('Gpo-Rule')
        }
        (Get-NRRecordSummary -Record @($record)).LastExternalKeys |
            Should-BeNull
        (Get-NRRecordSummary -Record @()).LastExternalKeys | Should-BeNull
    }
}

Describe 'record encoding' {
    It 'appends UTF-8 without BOM' {
        $path = Join-Path $TestDrive 'records.jsonl'
        Add-NRRecord -Path $path -Record @{ type = 'capture' }
        [System.IO.File]::ReadAllBytes($path)[0] | Should-Be 123
    }
}
