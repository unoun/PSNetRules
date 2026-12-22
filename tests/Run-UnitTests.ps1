#requires -Version 7
# Unit test suite with its coverage gate.
[CmdletBinding()]
param(
    [ValidateRange(0, 100)]
    [int] $CoverageTarget = 99
)

$ErrorActionPreference = 'Stop'
Import-Module Pester -MinimumVersion 6.0.0 -DisableNameChecking -ErrorAction Stop

$repositoryRoot = Split-Path -Parent $PSScriptRoot
$coverageDirectory = Join-Path $repositoryRoot 'coverage'
if (-not (Test-Path -LiteralPath $coverageDirectory -PathType Container)) {
    New-Item -ItemType Directory -Path $coverageDirectory -Force | Out-Null
}

# Coverage denominator is every product file: the public module, all
# internal parts under src/, and the CLI entry point, matching the
# product-code budget in Invoke-Verification.ps1. Deriving the list from
# the filesystem keeps a new part from silently dropping out.
$coveragePaths = @(
    Get-ChildItem -LiteralPath (Join-Path $repositoryRoot 'src') |
        Where-Object { $_.Extension -in '.ps1', '.psm1' } |
        ForEach-Object { $_.FullName }
    Join-Path $repositoryRoot 'PSNetRules.ps1'
)

$config = New-PesterConfiguration
$config.Run.Path = $PSScriptRoot
$config.Run.PassThru = $true
$config.Should.DisableV5 = $true
$config.Output.Verbosity = 'Normal'
$config.CodeCoverage.Enabled = $true
$config.CodeCoverage.Path = $coveragePaths
$config.CodeCoverage.CoveragePercentTarget = $CoverageTarget
$config.CodeCoverage.OutputPath = Join-Path $coverageDirectory 'coverage.xml'

# CoveragePercentTarget only colours Pester's report; it never fails the
# run. Enforce the target here so a coverage shortfall is a gate failure,
# while keeping the exit code's meaning: failed test count, plus one when
# coverage misses the target.
$result = Invoke-Pester -Configuration $config
$coverage = $result.CodeCoverage
$coverageMissed = $coverage.CoveragePercent -lt $CoverageTarget
if ($coverageMissed) {
    Write-Information ('Coverage gate failed: {0:N2}% covered, target {1}%. Missed commands:' -f
        $coverage.CoveragePercent, $CoverageTarget) -InformationAction Continue
    foreach ($missed in $coverage.CommandsMissed) {
        Write-Information ('  {0}:{1} {2}' -f $missed.File, $missed.Line,
            ($missed.Command -replace '\s+', ' ')) -InformationAction Continue
    }
}
exit ($result.FailedCount + [int]$coverageMissed)
