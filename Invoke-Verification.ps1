#requires -Version 7
<#
.SYNOPSIS
    Runs every PSNetRules quality gate and reports a pass/fail summary.

.DESCRIPTION
    Runs, in order: PSScriptAnalyzer (zero findings), PSComplexity
    (cyclomatic and cognitive at most 15, including src/Redesign), the
    redesign Pester suite with its coverage target, the legacy Pester
    suite with its coverage target, every PSMutant redesign shard under
    configs/ (all 13 operators, break 100, one process per shard), and
    the budget gates from docs/redesign-spec.md section 13 (redesign
    product code lines, mutants per shard; the redesign test time budget
    is enforced inside its gate).

    Every gate runs even if an earlier one fails. The script exits 0 only
    when all gates pass, and 1 otherwise, with a summary table naming the
    failed gates.

    Contract and integration tests are not included: they need an
    elevated Windows machine and stay separate (see README).

.PARAMETER SkipLegacyTests
    Skips the legacy Pester suite. Intended for use once the legacy
    implementation is removed, or for a quick redesign-only check.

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
    [switch] $SkipLegacyTests,
    [switch] $SkipMutation,
    [ValidateRange(0, 100)]
    [int] $CoverageTarget = 99,
    [ValidateRange(1, 100000)]
    [int] $MaxProductLines = 2300,
    [ValidateRange(1, 10000)]
    [int] $MaxMutantsPerShard = 150,
    [ValidateRange(1, 3600)]
    [int] $MaxRedesignTestSeconds = 60,
    [ValidateRange(1, 86400)]
    [int] $MaxVerificationSeconds = 1200
)

$ErrorActionPreference = 'Stop'
$repositoryRoot = $PSScriptRoot
$pwshPath = (Get-Process -Id $PID).Path
# Budget values are collected here so the gate bodies below read one
# table instead of reaching for script parameters from inside scriptblocks.
# The redesign test budget is wall-clock for the child process, which
# includes pwsh startup and coverage processing on top of the roughly
# 16 seconds of test execution; 60 seconds catches an order-of-magnitude
# regression without failing on shared-CPU variance. The 30-second
# guideline in the spec is for test execution itself.
$budget = @{
    CoverageTarget         = $CoverageTarget
    MaxProductLines        = $MaxProductLines
    MaxMutantsPerShard     = $MaxMutantsPerShard
    MaxRedesignTestSeconds = $MaxRedesignTestSeconds
    MaxVerificationSeconds = $MaxVerificationSeconds
}
$gateResults = [System.Collections.Generic.List[object]]::new()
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
    }
    catch {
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
        [string[]] $ArgumentList
    )

    $process = Start-Process -FilePath $pwshPath -ArgumentList $ArgumentList `
        -WorkingDirectory $repositoryRoot -NoNewWindow -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        throw "Child pwsh exited with code $($process.ExitCode): $($ArgumentList -join ' ')"
    }
}

# --- PSScriptAnalyzer: zero findings across the repository. ---
$null = Invoke-Gate -Name 'PSScriptAnalyzer' -Body {
    Import-Module PSScriptAnalyzer -ErrorAction Stop
    $findings = @(
        Invoke-ScriptAnalyzer `
            -Path $repositoryRoot `
            -CustomRulePath (Join-Path $repositoryRoot 'PSScriptAnalyzerRules.psm1') `
            -IncludeDefaultRules `
            -Settings (Join-Path $repositoryRoot 'PSScriptAnalyzerSettings.psd1')
    )
    if ($findings.Count -gt 0) {
        foreach ($finding in $findings) {
            Write-Information (('  {0}:{1} [{2}/{3}] {4}' -f $finding.ScriptPath,
                    $finding.Line, $finding.RuleName, $finding.Severity,
                    $finding.Message)) -InformationAction Continue
        }
        throw "PSScriptAnalyzer reported $($findings.Count) finding(s)."
    }
    '0 findings'
}

# --- PSComplexity: at most 15, legacy module and redesign modules. ---
$null = Invoke-Gate -Name 'PSComplexity' -Body {
    Import-Module PSComplexity -ErrorAction Stop
    $srcPath = Join-Path $repositoryRoot 'src'
    $measurements = @(Measure-PSComplexity -Path $srcPath -Recurse)
    $violations = @($measurements |
            Where-Object { $_.Cyclomatic -gt 15 -or $_.Cognitive -gt 15 } |
            Sort-Object File, Line)
    if ($violations.Count -gt 0) {
        Write-Information 'PSComplexity violations (limit 15):' -InformationAction Continue
        foreach ($violation in $violations) {
            Write-Information (('  {0}:{1} {2} cyclomatic={3} cognitive={4}' -f
                    $violation.File, $violation.Line, $violation.Unit,
                    $violation.Cyclomatic, $violation.Cognitive)) `
                -InformationAction Continue
        }
        throw "PSComplexity gate failed: $($violations.Count) unit(s) exceed 15."
    }
    'max cyclomatic/cognitive <= 15 (src, recursive)'
}

# --- Redesign Pester suite with coverage, plus its time budget. ---
$redesignSeconds = Invoke-Gate -Name 'Pester (redesign)' -Body {
    $runner = Join-Path $repositoryRoot 'tests/Run-RedesignTests.ps1'
    Invoke-ChildPwsh -ArgumentList @(
        '-NoProfile', '-File', "`"$runner`"",
        '-CoverageTarget', "$($budget.CoverageTarget)"
    )
    "coverage target $($budget.CoverageTarget)%"
}
if ($redesignSeconds -gt $budget.MaxRedesignTestSeconds) {
    $gateResults[$gateResults.Count - 1].Result = 'Fail'
    $gateResults[$gateResults.Count - 1].Detail =
        "took $([math]::Round($redesignSeconds, 1))s, budget is $($budget.MaxRedesignTestSeconds)s"
}

# --- Legacy Pester suite with coverage. ---
if ($SkipLegacyTests) {
    $gateResults.Add([pscustomobject]@{
        Gate = 'Pester (legacy)'; Result = 'Skipped'; Seconds = 0
        Detail = '-SkipLegacyTests'
    })
}
else {
    $null = Invoke-Gate -Name 'Pester (legacy)' -Body {
        $runner = Join-Path $repositoryRoot 'tests/Run-UnitTests.ps1'
        Invoke-ChildPwsh -ArgumentList @(
            '-NoProfile', '-File', "`"$runner`"",
            '-CoverageTarget', "$($budget.CoverageTarget)"
        )
        "coverage target $($budget.CoverageTarget)%"
    }
}

# --- PSMutant redesign shards, one process per shard. ---
$shardConfigs = @(
    Get-ChildItem -Path (Join-Path $repositoryRoot 'configs') `
        -Filter 'psmutant-redesign-*.json' |
        Sort-Object Name
)
if ($SkipMutation) {
    $gateResults.Add([pscustomobject]@{
        Gate = 'PSMutant (all shards)'; Result = 'Skipped'; Seconds = 0
        Detail = '-SkipMutation'
    })
}
else {
    foreach ($shardConfig in $shardConfigs) {
        $shardName = $shardConfig.BaseName -replace '^psmutant-redesign-', ''
        $configPath = $shardConfig.FullName
        $null = Invoke-Gate -Name "PSMutant ($shardName)" -Body {
            $escapedPath = $configPath -replace "'", "''"
            $command = "Import-Module PSMutant -ErrorAction Stop; " +
                "`$result = Invoke-PSMutation -ConfigFile '$escapedPath'; " +
                'exit $result.ExitCode'
            Invoke-ChildPwsh -ArgumentList @('-NoProfile', '-Command', "`"$command`"")

            $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
            $reportPath = Join-Path $repositoryRoot $config.reportPath
            $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
            $shardTotals.Add([pscustomobject]@{
                Shard = $shardName; Total = [int]$report.total
            })
            "$($report.killed)/$($report.total) killed"
        }
    }
}

# --- Budget gates (spec section 13). ---
$null = Invoke-Gate -Name 'Budget' -Body {
    $productLines = 0
    $productFiles = @(Get-ChildItem -Path (Join-Path $repositoryRoot 'src/Redesign') -Filter '*.psm1') +
        @(Get-Item -LiteralPath (Join-Path $repositoryRoot 'PSNetRules.Next.ps1'))
    foreach ($moduleFile in $productFiles) {
        $productLines += @(Get-Content -LiteralPath $moduleFile.FullName).Count
    }
    if ($productLines -gt $budget.MaxProductLines) {
        throw "Redesign product code is $productLines lines, budget is $($budget.MaxProductLines)."
    }
    $detail = "product code $productLines/$($budget.MaxProductLines) lines"
    if ($shardTotals.Count -gt 0) {
        $largestShard = ($shardTotals | Measure-Object Total -Maximum).Maximum
        if ($largestShard -gt $budget.MaxMutantsPerShard) {
            throw "Largest mutant shard is $largestShard, budget is $($budget.MaxMutantsPerShard)."
        }
        $detail += "; largest shard $largestShard/$($budget.MaxMutantsPerShard) mutants"
    }
    else {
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

$failedGates = @($gateResults | Where-Object Result -eq 'Fail')
if ($failedGates.Count -gt 0) {
    Write-Information "Verification FAILED: $($failedGates.Gate -join ', ')" -InformationAction Continue
    exit 1
}
Write-Information 'Verification passed.' -InformationAction Continue
exit 0
