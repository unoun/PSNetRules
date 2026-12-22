#requires -Version 7
<#
.SYNOPSIS
    Runs every PSNetRules quality gate and reports a pass/fail summary.

.DESCRIPTION
    Runs, in order: PSScriptAnalyzer (zero findings over the root and
    contract-tests scripts, through PSNetRules.PSScriptAnalyzer.ps1),
    the formatter check (every PowerShell file in canonical
    Invoke-Formatter form, see Format-Code.ps1), PSComplexity
    (cyclomatic and cognitive at most 15 over src/, through
    PSNetRules.PSComplexity.ps1), markdownlint over
    README.md and the specification documents, the Pester suite with
    its coverage target, a Measure-Performance.ps1 smoke run on a
    small synthetic inventory (so the helper script cannot drift from
    the internal shapes it passes), a stale-session check that loads an
    older module (its Config part missing a function) at the same
    path before running
    Measure-Performance.ps1 and PSNetRules.ps1 in that session, every
    PSMutant shard under
    configs/ (all 13
    operators, break 100, one process per shard), and the budget gates
    from docs/spec.md section 13 (product code lines, mutants per
    shard; the test time budget is enforced inside its gate).

    Every gate runs even if an earlier one fails. The script exits 0 only
    when all gates pass, and 1 otherwise, with a summary table naming the
    failed gates.

    Contract and integration tests are not included: they need an
    elevated Windows machine and stay separate (see README).

.PARAMETER ChangedMutationOnly
    Runs only the PSMutant shards affected by files changed since
    -MutationBaseRef (default HEAD, so uncommitted and untracked files).
    A changed internal part also selects the shards of every part
    that calls its functions, directly or transitively; the call
    graph is derived from the function definitions and references
    in src/, so it cannot drift from the code. A changed test file
    selects the shards that list it, a changed shard config selects
    that shard, and a change to shared infrastructure (the root
    module, default policies,
    tests/Common, this script) selects every shard. Shards that do
    not run are listed as Skipped in the summary, never as passed.
    The default remains every shard; this mode is opt-in for
    iteration and does not replace a full run before merging.

.PARAMETER MutationBaseRef
    Git ref the changed-file set is computed against. Use HEAD for
    uncommitted work, or an earlier ref such as HEAD~1 or a branch
    point to cover committed work.

.PARAMETER SkipMutation
    Skips the PSMutant shards. A full mutation run takes several minutes
    (314 mutants across 9 shards at the time of writing, about 6 minutes
    on the development VM), so use this for a quick check; the default
    includes mutation because break 100 is a release gate, not an
    occasional audit.

.EXAMPLE
    pwsh -NoProfile -File ./Invoke-Verification.ps1

.EXAMPLE
    pwsh -NoProfile -File ./Invoke-Verification.ps1 -SkipMutation
#>
[CmdletBinding()]
param(
    [switch] $SkipMutation,
    [switch] $ChangedMutationOnly,
    [string] $MutationBaseRef = 'HEAD',
    [ValidateRange(0, 100)]
    [int] $CoverageTarget = 99,
    [ValidateRange(1, 100000)]
    [int] $MaxProductLines = 2500,
    [ValidateRange(1, 10000)]
    [int] $MaxMutantsPerShard = 150,
    [ValidateRange(1, 3600)]
    [int] $MaxTestSeconds = 60,
    [ValidateRange(1, 86400)]
    [int] $MaxVerificationSeconds = 1200
)

$ErrorActionPreference = 'Stop'
$repositoryRoot = $PSScriptRoot
$pwshPath = (Get-Process -Id $PID).Path
# Budget values are collected here so the gate bodies below read one
# table instead of reaching for script parameters from inside scriptblocks.
# The test budget is wall-clock for the child process, which
# includes pwsh startup and coverage processing on top of the roughly
# 16 seconds of test execution; 60 seconds catches an order-of-magnitude
# regression without failing on shared-CPU variance. The 30-second
# guideline in the spec is for test execution itself.
$budget = @{
    CoverageTarget         = $CoverageTarget
    MaxProductLines        = $MaxProductLines
    MaxMutantsPerShard     = $MaxMutantsPerShard
    MaxTestSeconds         = $MaxTestSeconds
    MaxVerificationSeconds = $MaxVerificationSeconds
}
$gateResults = [System.Collections.Generic.List[object]]::new()
# Child processes get empty stdin: a mutant that falls through to
# reading stdin (declare) must see EOF, not block on the terminal.
$emptyStdin = Join-Path ([System.IO.Path]::GetTempPath()) 'psnetrules-empty-stdin.txt'
if (-not (Test-Path -LiteralPath $emptyStdin)) {
    New-Item -ItemType File -Path $emptyStdin | Out-Null
}
$verificationStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$shardTotals = [System.Collections.Generic.List[object]]::new()

function Invoke-Gate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Name,
        [Parameter(Mandatory)]
        [scriptblock] $Body
    )

    Write-Information '' -InformationAction Continue
    Write-Information "=== $Name ===" -InformationAction Continue
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $result = 'Pass'
    $detail = ''
    try {
        $detail = [string](& $Body)
    } catch {
        $result = 'Fail'
        $detail = $_.Exception.Message
        Write-Information "FAILED: $detail" -InformationAction Continue
    }
    $stopwatch.Stop()
    $gateResults.Add([pscustomobject]@{
            Gate    = $Name
            Result  = $result
            Seconds = [math]::Round($stopwatch.Elapsed.TotalSeconds, 1)
            Detail  = $detail
        })
    $stopwatch.Elapsed.TotalSeconds
}

function Invoke-ChildPwsh {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string[]] $ArgumentList,
        [switch] $CaptureOutput
    )

    if (-not $CaptureOutput) {
        $process = Start-Process -FilePath $pwshPath -ArgumentList $ArgumentList `
            -WorkingDirectory $repositoryRoot -NoNewWindow -Wait -PassThru `
            -RedirectStandardInput $emptyStdin
        if ($process.ExitCode -ne 0) {
            throw "Child pwsh exited with code $($process.ExitCode): $($ArgumentList -join ' ')"
        }
        return
    }
    $stdoutPath = Join-Path ([System.IO.Path]::GetTempPath()) `
    ('psnetrules-child-' + [guid]::NewGuid().ToString('N') + '.out')
    $stderrPath = "$stdoutPath.err"
    try {
        $process = Start-Process -FilePath $pwshPath -ArgumentList $ArgumentList `
            -WorkingDirectory $repositoryRoot -NoNewWindow -Wait -PassThru `
            -RedirectStandardInput $emptyStdin `
            -RedirectStandardOutput $stdoutPath `
            -RedirectStandardError $stderrPath
        if ($process.ExitCode -ne 0) {
            foreach ($path in $stdoutPath, $stderrPath) {
                if (Test-Path -LiteralPath $path) {
                    foreach ($line in Get-Content -LiteralPath $path) {
                        Write-Information $line -InformationAction Continue
                    }
                }
            }
            throw "Child pwsh exited with code $($process.ExitCode): $($ArgumentList -join ' ')"
        }
    } finally {
        Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force `
            -ErrorAction Ignore
    }
}

# --- PSScriptAnalyzer: run the helper script itself, so it cannot drift
# from the gate. Its scope is the root and contract-tests scripts. ---
$null = Invoke-Gate -Name 'PSScriptAnalyzer' -Body {
    $analyzer = Join-Path $repositoryRoot 'PSNetRules.PSScriptAnalyzer.ps1'
    Invoke-ChildPwsh -CaptureOutput -ArgumentList @(
        '-NoProfile', '-File', "`"$analyzer`""
    )
    '0 findings (root and contract-tests, through PSNetRules.PSScriptAnalyzer.ps1)'
}

# --- Formatter: every PowerShell file in canonical form. ---
$null = Invoke-Gate -Name 'Formatter' -Body {
    $formatter = Join-Path $repositoryRoot 'Format-Code.ps1'
    Invoke-ChildPwsh -ArgumentList @(
        '-NoProfile', '-File', "`"$formatter`"", '-Check'
    )
    'all PowerShell files formatted (FormatterSettings.psd1)'
}

# --- PSComplexity: run the helper script itself. Output is captured and
# shown only on failure, where its table names the violating units. ---
$null = Invoke-Gate -Name 'PSComplexity' -Body {
    $complexity = Join-Path $repositoryRoot 'PSNetRules.PSComplexity.ps1'
    Invoke-ChildPwsh -CaptureOutput -ArgumentList @(
        '-NoProfile', '-File', "`"$complexity`""
    )
    'max cyclomatic/cognitive <= 15 (src, recursive, through PSNetRules.PSComplexity.ps1)'
}

# --- markdownlint: README and the specification documents, config in
# .markdownlint.yaml. Pinned so a new rule cannot break the gate. ---
$null = Invoke-Gate -Name 'markdownlint' -Body {
    $npx = Get-Command npx -ErrorAction Stop
    Push-Location $repositoryRoot
    try {
        $output = @(& $npx.Source --yes 'markdownlint-cli2@0.25.0' `
                'docs/spec.md' 'docs/report-and-declare-formats.md' `
                'docs/windows-firewall-rule-model.md' `
                'README.md' 2>&1)
        if ($LASTEXITCODE -ne 0) {
            foreach ($line in $output) {
                Write-Information ([string]$line) -InformationAction Continue
            }
            throw "markdownlint exited with code $LASTEXITCODE."
        }
    } finally { Pop-Location }
    '0 issues (README.md, docs/spec.md, docs/report-and-declare-formats.md, docs/windows-firewall-rule-model.md)'
}

# --- Pester suite with coverage, plus its time budget. ---
$testSeconds = Invoke-Gate -Name 'Pester' -Body {
    $runner = Join-Path $repositoryRoot 'tests/Run-UnitTests.ps1'
    Invoke-ChildPwsh -ArgumentList @(
        '-NoProfile', '-File', "`"$runner`"",
        '-CoverageTarget', "$($budget.CoverageTarget)"
    )
    "coverage target $($budget.CoverageTarget)%"
}
$gateResults[$gateResults.Count - 1].Detail +=
"; took $([math]::Round($testSeconds, 1))s/$($budget.MaxTestSeconds)s"
if ($testSeconds -gt $budget.MaxTestSeconds) {
    $gateResults[$gateResults.Count - 1].Result = 'Fail'
}

# --- Performance helper smoke run: shape drift, not the timing target.
# The 600-rule measurement stays a manual run (spec section 13); four
# rules exercise capture post-processing and report end to end. ---
$null = Invoke-Gate -Name 'Performance smoke' -Body {
    $measure = Join-Path $repositoryRoot 'Measure-Performance.ps1'
    Invoke-ChildPwsh -ArgumentList @(
        '-NoProfile', '-File', "`"$measure`"", '-RuleCount', '4'
    )
    'Measure-Performance.ps1 runs (4 synthetic rules)'
}

# --- Stale-session entry points: updating files does not restart the
# user's console, so an older module can already be loaded at the same
# path when an entry point runs again. ---
$null = Invoke-Gate -Name 'Stale-session entry points' -Body {
    $check = Join-Path $repositoryRoot 'tests/Invoke-StaleSessionCheck.ps1'
    Invoke-ChildPwsh -ArgumentList @(
        '-NoProfile', '-File', "`"$check`""
    )
    'Measure-Performance.ps1, init, and validate run with a stale module loaded'
}

function Get-ChangedShardName {
    [CmdletBinding()]
    [OutputType([object[]], [System.Array])]
    param(
        [Parameter(Mandatory)] [string] $BaseRef,
        [Parameter(Mandatory)] [object[]] $ShardConfig
    )

    $changed = @(
        & git -C $repositoryRoot diff --name-only $BaseRef
        & git -C $repositoryRoot ls-files --others --exclude-standard
    ) | Sort-Object -Unique
    if ($LASTEXITCODE -ne 0) {
        throw "git diff against '$BaseRef' failed."
    }
    Write-Information "Changed files since ${BaseRef}: $($changed.Count)" `
        -InformationAction Continue
    foreach ($file in $changed) {
        Write-Information "  $file" -InformationAction Continue
    }

    # Call graph derived from the parts themselves: each part depends
    # on the parts defining the functions it references.
    $partFile = @(Get-ChildItem (Join-Path $repositoryRoot 'src') `
            -Filter 'PSNetRules.*.ps1')
    $functionPart = @{}
    foreach ($file in $partFile) {
        $partName = $file.BaseName -replace '^PSNetRules\.', ''
        $text = Get-Content -LiteralPath $file.FullName -Raw
        foreach ($match in [regex]::Matches($text,
                '(?m)^function ([A-Za-z]+-[A-Za-z]+)')) {
            $functionPart[$match.Groups[1].Value] = $partName
        }
    }
    $imports = @{}
    foreach ($file in $partFile) {
        $partName = $file.BaseName -replace '^PSNetRules\.', ''
        $text = Get-Content -LiteralPath $file.FullName -Raw
        $names = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($functionName in $functionPart.Keys) {
            if ($functionPart[$functionName] -ne $partName -and
                $text -match "\b$([regex]::Escape($functionName))\b") {
                $null = $names.Add($functionPart[$functionName])
            }
        }
        $imports[$partName] = @($names)
    }

    $sharedInfrastructure = @(
        'src/PSNetRules.psm1',
        'src/default-policies.json',
        'Invoke-Verification.ps1',
        'tests/Invoke-StaleSessionCheck.ps1'
    )
    if (@($changed | Where-Object {
                $_ -in $sharedInfrastructure -or $_ -like 'tests/Common/*'
            }).Count -gt 0) {
        return @($ShardConfig | ForEach-Object {
                $_.BaseName -replace '^psmutant-', '' })
    }

    $affectedModule = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($file in $changed) {
        if ($file -match '^src/PSNetRules\.([A-Za-z]+)\.ps1$') {
            $null = $affectedModule.Add($Matches[1])
        }
    }
    # Transitive callers of every changed part.
    $grew = $true
    while ($grew) {
        $grew = $false
        foreach ($moduleName in $imports.Keys) {
            if ($affectedModule.Contains($moduleName)) { continue }
            if (@($imports[$moduleName] |
                        Where-Object { $affectedModule.Contains($_) }).Count -gt 0) {
                $null = $affectedModule.Add($moduleName)
                $grew = $true
            }
        }
    }
    if ($changed -contains 'PSNetRules.ps1') {
        $null = $affectedModule.Add('Cli')
    }

    $selected = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($configFile in $ShardConfig) {
        $shardName = $configFile.BaseName -replace '^psmutant-', ''
        $config = Get-Content -LiteralPath $configFile.FullName -Raw |
            ConvertFrom-Json
        $mutatedModule = @($config.mutate | ForEach-Object {
                if ($_ -match 'PSNetRules\.([A-Za-z]+)\.ps1$') { $Matches[1] }
            })
        $testFile = @($config.tests.PSObject.Properties |
                ForEach-Object { $_.Value })
        if (@($mutatedModule |
                    Where-Object { $affectedModule.Contains($_) }).Count -gt 0 -or
            @($testFile | Where-Object { $_ -in $changed }).Count -gt 0 -or
            "configs/$($configFile.Name)" -in $changed) {
            $null = $selected.Add($shardName)
        }
    }
    @($selected | Sort-Object)
}

# --- PSMutant shards, one process per shard. ---
$shardConfigs = @(
    Get-ChildItem -Path (Join-Path $repositoryRoot 'configs') `
        -Filter 'psmutant-*.json' |
        Sort-Object Name
)
if ($SkipMutation) {
    $gateResults.Add([pscustomobject]@{
            Gate = 'PSMutant (all shards)'; Result = 'Skipped'; Seconds = 0
            Detail = '-SkipMutation'
        })
} else {
    $selectedShard = $null
    if ($ChangedMutationOnly) {
        $selectedShard = @(Get-ChangedShardName -BaseRef $MutationBaseRef `
                -ShardConfig $shardConfigs)
        Write-Information ("Changed-only mutation: selected shard(s): " +
            $(if ($selectedShard.Count) { $selectedShard -join ', ' }
                else { '(none)' })) -InformationAction Continue
    }
    foreach ($shardConfig in $shardConfigs) {
        $shardName = $shardConfig.BaseName -replace '^psmutant-', ''
        if ($null -ne $selectedShard -and $shardName -notin $selectedShard) {
            $gateResults.Add([pscustomobject]@{
                    Gate = "PSMutant ($shardName)"; Result = 'Skipped'; Seconds = 0
                    Detail = "not selected by -ChangedMutationOnly (base $MutationBaseRef)"
                })
            continue
        }
        $configPath = $shardConfig.FullName
        $null = Invoke-Gate -Name "PSMutant ($shardName)" -Body {
            $escapedPath = $configPath -replace "'", "''"
            $command = "Import-Module PSMutant -ErrorAction Stop; " +
            "`$result = Invoke-PSMutation -ConfigFile '$escapedPath'; " +
            'exit $result.ExitCode'
            $process = Start-Process -FilePath $pwshPath `
                -ArgumentList @('-NoProfile', '-Command', "`"$command`"") `
                -WorkingDirectory $repositoryRoot -NoNewWindow -Wait -PassThru `
                -RedirectStandardInput $emptyStdin

            $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
            $reportPath = Join-Path $repositoryRoot $config.reportPath
            if (Test-Path -LiteralPath $reportPath) {
                $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
                # Record the total even when the shard fails, so the
                # per-shard budget gate sees every shard that ran.
                $shardTotals.Add([pscustomobject]@{
                        Shard = $shardName; Total = [int]$report.total
                    })
            }
            if ($process.ExitCode -ne 0) {
                throw "PSMutant shard $shardName exited with code $($process.ExitCode)."
            }
            "$($report.killed)/$($report.total) killed"
        }
    }
}

# --- Budget gates (spec section 13). ---
$null = Invoke-Gate -Name 'Budget' -Body {
    $productLines = 0
    $productFiles = @(Get-ChildItem -Path (Join-Path $repositoryRoot 'src') |
            Where-Object { $_.Extension -in '.ps1', '.psm1' }) +
    @(Get-Item -LiteralPath (Join-Path $repositoryRoot 'PSNetRules.ps1'))
    foreach ($moduleFile in $productFiles) {
        $productLines += @(Get-Content -LiteralPath $moduleFile.FullName).Count
    }
    if ($productLines -gt $budget.MaxProductLines) {
        throw "Product code is $productLines lines, budget is $($budget.MaxProductLines)."
    }
    $detail = "product code $productLines/$($budget.MaxProductLines) lines"
    if ($shardTotals.Count -gt 0) {
        $largestShard = ($shardTotals | Measure-Object Total -Maximum).Maximum
        if ($largestShard -gt $budget.MaxMutantsPerShard) {
            throw "Largest mutant shard is $largestShard, budget is $($budget.MaxMutantsPerShard)."
        }
        $detail += "; largest shard $largestShard/$($budget.MaxMutantsPerShard) mutants"
    } elseif ($ChangedMutationOnly) {
        $detail += '; shard size checked for selected shards only'
    } else {
        $detail += '; shard size not checked (mutation skipped)'
    }
    $detail
}

# --- Total time budget (spec section 13): 20 minutes for the whole run. ---
$verificationStopwatch.Stop()
$totalSeconds = $verificationStopwatch.Elapsed.TotalSeconds
$gateResults.Add([pscustomobject]@{
        Gate    = 'Total time'
        Result  = if ($totalSeconds -le $budget.MaxVerificationSeconds) { 'Pass' } else { 'Fail' }
        Seconds = [math]::Round($totalSeconds, 1)
        Detail  = "total $([math]::Round($totalSeconds, 1))s/$($budget.MaxVerificationSeconds)s"
    })

Write-Information '' -InformationAction Continue
Write-Information '=== Verification summary ===' -InformationAction Continue
foreach ($gateResult in $gateResults) {
    Write-Information (('  {0}: {1} ({2}s) {3}' -f $gateResult.Gate,
            $gateResult.Result, $gateResult.Seconds, $gateResult.Detail)) `
        -InformationAction Continue
}

# Time breakdown, slowest first, so a budget overrun shows where the
# time went instead of only the total.
$timedGates = @($gateResults | Where-Object Gate -NE 'Total time' |
        Sort-Object Seconds -Descending)
$gateSeconds = ($timedGates | Measure-Object Seconds -Sum).Sum
Write-Information '' -InformationAction Continue
Write-Information '=== Time breakdown (slowest first) ===' -InformationAction Continue
foreach ($gateResult in $timedGates) {
    $share = if ($totalSeconds -gt 0) {
        [math]::Round(100 * $gateResult.Seconds / $totalSeconds, 1)
    } else { 0 }
    Write-Information (('  {0}: {1}s ({2}% of total)' -f $gateResult.Gate,
            $gateResult.Seconds, $share)) -InformationAction Continue
}
$overhead = [math]::Round($totalSeconds - $gateSeconds, 1)
Write-Information ("  (gates sum $([math]::Round($gateSeconds, 1))s; " +
    "outside gates ${overhead}s; total $([math]::Round($totalSeconds, 1))s" +
    "/$($budget.MaxVerificationSeconds)s)") -InformationAction Continue
if ($totalSeconds -gt $budget.MaxVerificationSeconds) {
    $overBy = [math]::Round($totalSeconds - $budget.MaxVerificationSeconds, 1)
    Write-Information "  OVER BUDGET by ${overBy}s. Largest contributors:" `
        -InformationAction Continue
    $cumulative = 0
    foreach ($gateResult in $timedGates) {
        $cumulative += $gateResult.Seconds
        Write-Information (('    {0}: {1}s (cumulative {2}s)' -f $gateResult.Gate,
                $gateResult.Seconds, [math]::Round($cumulative, 1))) `
            -InformationAction Continue
        if ($cumulative -ge $overBy) { break }
    }
}

$failedGates = @($gateResults | Where-Object Result -EQ 'Fail')
if ($failedGates.Count -gt 0) {
    Write-Information "Verification FAILED: $($failedGates.Gate -join ', ')" -InformationAction Continue
    exit 1
}
Write-Information 'Verification passed.' -InformationAction Continue
exit 0
