#requires -Version 7
# Runner for the redesign contract tests, kept separate from
# Run-ContractTests.ps1 (legacy, PowerShell 5.1 premise) so each suite
# dies with the implementation it belongs to. Read-only; run elevated.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'Redesign contract tests require Windows. No system changes were made.'
}

Import-Module NetSecurity -ErrorAction Stop
Import-Module DnsClient -ErrorAction Stop
Import-Module Pester -MinimumVersion 6.0.0 -DisableNameChecking -ErrorAction Stop

Write-Information '' -InformationAction Continue
Write-Information 'PSNETRULES REDESIGN CONTRACT TESTS (READ ONLY)' `
    -InformationAction Continue
Write-Information '[READ ONLY] Check default command table cmdlets and parameters against this machine.' `
    -InformationAction Continue
Write-Information '[READ ONLY] Enumerate the real inventory and apply the inventory shape contract.' `
    -InformationAction Continue
Write-Information '[READ ONLY] Record PolicyStoreSourceType values, profile SystemDefaults, and Appx enumeration.' `
    -InformationAction Continue
Write-Information 'No Windows network settings are created, updated, or deleted.' `
    -InformationAction Continue
Write-Information '' -InformationAction Continue

$config = New-PesterConfiguration
$config.Run.Path = Join-Path $PSScriptRoot 'PSNetRules.Redesign.Contract.Tests.ps1'
$config.Run.Exit = $true
$config.Should.DisableV5 = $true
$config.Output.Verbosity = 'Detailed'

Invoke-Pester -Configuration $config
