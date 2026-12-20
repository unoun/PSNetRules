#requires -Version 7
<#
.SYNOPSIS
    PSNetRules CLI entry point. Exit codes: 0 = nothing needs attention, 1 = attention items,
    2 = error. See docs/spec.md section 14.
.EXAMPLE
    ./PSNetRules.ps1 init
    ./PSNetRules.ps1 capture
    ./PSNetRules.ps1 report
    ./PSNetRules.ps1 search -Match 'direction=Inbound,program~Dropbox'
    ./PSNetRules.ps1 declare -InputFile declaration.json
#>
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Position = 0)] [string] $Command = '', [string] $ConfigDir = '',
    [string] $Name = '', [string] $Match = '', [string] $TemplateKey = '',
    [switch] $Json, [switch] $Full, [switch] $Commands, [switch] $DryRun,
    [switch] $Garbage, [string] $InputFile = '')

Import-Module (Join-Path $PSScriptRoot 'src/PSNetRules.Cli.psm1') -DisableNameChecking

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
