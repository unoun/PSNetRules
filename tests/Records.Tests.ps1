Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"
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
                type      = 'capture'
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
                [ordered]@{
                    timestamp = '2026-12-01T00:00:00+09:00'; osBuild = '26100'; fullCheck = $true
                    templates = @(
                        [ordered]@{ key = 'a'; class = 'inbox'; count = 1 }
                        [ordered]@{ key = 'b'; class = 'capability'; count = 2 }
                    )
                }
                [ordered]@{
                    timestamp = '2026-12-19T00:00:00+09:00'; osBuild = '26200'; fullCheck = $false
                    templates = @(
                        [ordered]@{ key = 'a'; class = 'inbox'; count = 3 }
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
                [ordered]@{
                    timestamp = '2026-12-01T00:00:00+09:00'; osBuild = '26100'; fullCheck = $true
                    policyHash = 'policy-1'; declarationHash = 'decl-1'; baselineHash = 'base-1'
                    templates = @()
                }
                [ordered]@{
                    timestamp = '2026-12-19T00:00:00+09:00'; osBuild = '26100'; fullCheck = $false
                    policyHash = 'policy-2'
                    templates  = @()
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
            $record = [ordered]@{
                type = 'capture'; timestamp = '2026-12-19T12:00:00+09:00'
                osBuild = '26100'; fullCheck = $false; templates = @()
                externalKeys = @('GroupPolicy||GPO|Inbound')
            }
            $later = [ordered]@{
                type = 'capture'; timestamp = '2026-12-19T13:00:00+09:00'
                osBuild = '26100'; fullCheck = $false; templates = @()
                externalKeys = $null
            }
            (Get-NRRecordSummary -Record @($record, $later)).LastExternalKeys |
                Should-BeCollection @('GroupPolicy||GPO|Inbound')
        }
        It 'treats old externalNames-only records as unknown' {
            # Records written before externalKeys existed cannot support
            # key-based comparison; $null makes report treat the next
            # capture as a first capture instead of flagging everything.
            $record = [ordered]@{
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

    Describe 'Invoke-NRRecordCompaction' {
        BeforeAll {
            function Add-CaptureRecord {
                param([string] $Path, [int] $Index)
                Add-NRRecord -Path $Path -Record @{
                    type      = 'capture'
                    timestamp = '2026-12-{0:d2}T00:00:00+09:00' -f (1 + $Index)
                    osBuild = '26100'; fullCheck = ($Index -eq 0)
                    policyHash = "policy-$Index"; declarationHash = 'decl'
                    baselineHash = 'base'; externalKeys = @('Dynamic||ICS|Inbound')
                    templates = @(
                        @{ key = 'a'; class = 'inbox'; count = 1 }
                        @{ key = "gone-$Index"; class = 'residual'; count = 1 }
                    )
                }
            }
            function ConvertTo-SummaryText {
                param([object] $Summary)
                $templates = foreach ($key in $Summary.Templates.Keys | Sort-Object) {
                    $t = $Summary.Templates[$key]
                    "$key $($t.Class) $($t.FirstSeen) $($t.LastSeen) $($t.Count)"
                }
                (@($Summary.LastFullCheck, $Summary.LastOsBuild,
                    $Summary.LastPolicyHash, $Summary.LastDeclarationHash,
                    $Summary.LastBaselineHash, $Summary.LastTimestamp,
                    ($Summary.LastExternalKeys -join ',')) + $templates) -join "`n"
            }
        }
        It 'folds old captures and keeps derivation identical' {
            $path = Join-Path $TestDrive 'compact.jsonl'
            foreach ($index in 0..24) { Add-CaptureRecord -Path $path -Index $index }
            $before = ConvertTo-SummaryText (Get-NRRecordSummary `
                    -Record @(Read-NRRecord -Path $path))
            $result = Invoke-NRRecordCompaction -Path $path -ThresholdBytes 1
            $result.Compacted | Should-BeTrue
            $result.FoldedCount | Should-Be 5
            $records = @(Read-NRRecord -Path $path)
            $records.Count | Should-Be 21
            $records[0].type | Should-Be 'summary'
            @($records | Where-Object { $_.type -eq 'capture' }).Count |
                Should-Be 20
            ConvertTo-SummaryText (Get-NRRecordSummary -Record $records) |
                Should-Be $before
        }
        It 'does nothing under the threshold or when disabled' {
            $path = Join-Path $TestDrive 'small.jsonl'
            foreach ($index in 0..24) { Add-CaptureRecord -Path $path -Index $index }
            $idle = Invoke-NRRecordCompaction -Path $path
            $idle.Compacted | Should-BeFalse
            $idle.FoldedCount | Should-Be 0
            (Invoke-NRRecordCompaction -Path $path -ThresholdBytes 0).Compacted |
                Should-BeFalse
            @(Read-NRRecord -Path $path).Count | Should-Be 25
        }
        It 'keeps recent captures even when the file stays large' {
            $path = Join-Path $TestDrive 'recent.jsonl'
            foreach ($index in 0..19) { Add-CaptureRecord -Path $path -Index $index }
            (Invoke-NRRecordCompaction -Path $path -ThresholdBytes 1).Compacted |
                Should-BeFalse
        }
        It 'honors -WhatIf and a missing file' {
            $path = Join-Path $TestDrive 'whatif-compact.jsonl'
            foreach ($index in 0..24) { Add-CaptureRecord -Path $path -Index $index }
            (Invoke-NRRecordCompaction -Path $path -ThresholdBytes 1 -WhatIf).Compacted |
                Should-BeFalse
            @(Read-NRRecord -Path $path).Count | Should-Be 25
            (Invoke-NRRecordCompaction -Path (Join-Path $TestDrive 'absent.jsonl') `
                -ThresholdBytes 1).Compacted | Should-BeFalse
        }
        It 'compacts again over an existing summary' {
            $path = Join-Path $TestDrive 'twice.jsonl'
            foreach ($index in 0..24) { Add-CaptureRecord -Path $path -Index $index }
            $null = Invoke-NRRecordCompaction -Path $path -ThresholdBytes 1
            foreach ($index in 25..29) {
                Add-NRRecord -Path $path -Record @{
                    type = 'capture'; timestamp = '2027-01-01T00:00:00+09:00'
                    osBuild = '26200'; fullCheck = $false; templates = @()
                }
            }
            $before = ConvertTo-SummaryText (Get-NRRecordSummary `
                    -Record @(Read-NRRecord -Path $path))
            (Invoke-NRRecordCompaction -Path $path -ThresholdBytes 1).Compacted |
                Should-BeTrue
            ConvertTo-SummaryText (Get-NRRecordSummary `
                    -Record @(Read-NRRecord -Path $path)) | Should-Be $before
        }
    }

    Describe 'Invoke-NRRecordCompaction boundaries' {
        It 'does not compact at exactly the threshold' {
            $path = Join-Path $TestDrive 'exact.jsonl'
            foreach ($index in 0..24) {
                Add-NRRecord -Path $path -Record @{
                    type = 'capture'; timestamp = '2026-12-01T00:00:00+09:00'
                    osBuild = '26100'; fullCheck = $false; templates = @()
                }
            }
            $size = (Get-Item -LiteralPath $path).Length
            (Invoke-NRRecordCompaction -Path $path -ThresholdBytes $size).Compacted |
                Should-BeFalse
            (Invoke-NRRecordCompaction -Path $path `
                -ThresholdBytes ($size - 1)).Compacted | Should-BeTrue
            [System.IO.File]::ReadAllBytes($path)[0] | Should-Be 123
        }
        It 'preserves unknown record types and skips blank lines' {
            $path = Join-Path $TestDrive 'unknown.jsonl'
            Add-NRRecord -Path $path -Record @{ type = 'future-kind'; note = 'keep' }
            Add-Content -LiteralPath $path -Value ''
            foreach ($index in 0..24) {
                Add-NRRecord -Path $path -Record @{
                    type = 'capture'; timestamp = '2026-12-01T00:00:00+09:00'
                    osBuild = '26100'; fullCheck = $false; templates = @()
                }
            }
            (Invoke-NRRecordCompaction -Path $path -ThresholdBytes 1).Compacted |
                Should-BeTrue
            (Get-Content -LiteralPath $path -Raw) | Should-MatchString 'future-kind'
            $summary = Get-NRRecordSummary -Record @(Read-NRRecord -Path $path)
            $summary.LastFullCheck | Should-BeNull
            $summary.LastExternalKeys | Should-BeNull
            $summary.LastPolicyHash | Should-BeNull
        }
    }

    Describe 'record summary class counts' {
        It 'derives the last class counts for report deltas' {
            $record = [ordered]@{
                type = 'capture'; timestamp = '2026-12-01T00:00:00+09:00'
                osBuild = '26100'; templates = @()
                classCounts = [ordered]@{ capability = 7 }
            }
            $later = [ordered]@{
                type = 'capture'; timestamp = '2026-12-02T00:00:00+09:00'
                osBuild = '26100'; templates = @(); classCounts = $null
            }
            $summary = Get-NRRecordSummary -Record @($record, $later)
            $summary.LastClassCounts.capability | Should-Be 7
        }
    }
}
