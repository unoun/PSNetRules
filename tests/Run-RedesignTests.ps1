#requires -Version 7
# Quality gate for the redesign modules under src/Redesign, kept separate
# from Run-UnitTests.ps1 so the legacy suite and its coverage gate stay
# untouched while the new implementation grows beside it.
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

$moduleNames = 'Config', 'Predicate', 'Classify', 'Template', 'Policy', 'Records', 'Provider', 'Capture', 'Report', 'Garbage', 'Query', 'Backup', 'Cli'
$coveragePaths = foreach ($moduleName in $moduleNames) {
    Join-Path $repositoryRoot "src/Redesign/PSNetRules.$moduleName.psm1"
}

$config = New-PesterConfiguration
$config.Run.Path = Join-Path $PSScriptRoot 'Redesign'
$config.Run.Exit = $true
$config.Should.DisableV5 = $true
$config.Output.Verbosity = 'Normal'
$config.CodeCoverage.Enabled = $true
$config.CodeCoverage.Path = $coveragePaths
$config.CodeCoverage.CoveragePercentTarget = $CoverageTarget
$config.CodeCoverage.OutputPath = Join-Path $coverageDirectory 'redesign-coverage.xml'

Invoke-Pester -Configuration $config
