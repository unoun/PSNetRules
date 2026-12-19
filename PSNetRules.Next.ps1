#requires -Version 7
<#
.SYNOPSIS
    PSNetRules redesign CLI entry point (parallel to the legacy
    PSNetRules.ps1, which remains untouched until the redesign replaces
    it). Exit codes: 0 = nothing needs attention, 1 = attention items,
    2 = error. See docs/redesign-spec.md section 14.
.EXAMPLE
    ./PSNetRules.Next.ps1 init
    ./PSNetRules.Next.ps1 capture
    ./PSNetRules.Next.ps1 report
    ./PSNetRules.Next.ps1 search -Match 'direction=Inbound,program~Dropbox'
    ./PSNetRules.Next.ps1 declare -InputFile declaration.json
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('init', 'capture', 'report', 'garbage', 'explain',
        'validate', 'policy', 'backup', 'search', 'declare')]
    [string] $Command,
    [string] $ConfigDir = '',
    [string] $Name = '',
    [string] $Match = '',
    [string] $TemplateKey = '',
    [switch] $Json,
    [switch] $Full,
    [switch] $Commands,
    [switch] $DryRun,
    [switch] $Garbage,
    [string] $InputFile = ''
)

Import-Module (Join-Path $PSScriptRoot 'src/Redesign/PSNetRules.Cli.psm1') `
    -DisableNameChecking

try {
    $result = Invoke-NRCommand -Command $Command -ConfigDir $ConfigDir `
        -Name $Name -Match $Match -TemplateKey $TemplateKey -Json:$Json `
        -Full:$Full -Commands:$Commands -DryRun:$DryRun -Garbage:$Garbage `
        -InputFile $InputFile `
        -WhatIf:$WhatIfPreference
    Write-Output $result.Output
    exit $result.ExitCode
}
catch {
    Write-Error $_.Exception.Message
    exit 2
}
