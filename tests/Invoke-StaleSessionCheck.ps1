#requires -Version 7
<#
.SYNOPSIS
    Checks entry points in a session that already loaded an older module.

.DESCRIPTION
    Copies the entry points and modules to a temporary directory, removes
    Read-NRJsonFile from the copied Config module, and loads that older
    module at the same path in a child session. The child then restores the
    current Config file and runs Measure-Performance.ps1 and
    PSNetRules.ps1 without restarting. A second child repeats the stale
    load before validate. This covers updating files while keeping the
    same console open; a fresh-session smoke run cannot cover it.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$pwshPath = (Get-Process -Id $PID).Path
$workRoot = Join-Path ([System.IO.Path]::GetTempPath()) `
('PSNetRules-StaleSession-' + [guid]::NewGuid().ToString('N'))
$sourceConfig = Join-Path $repositoryRoot 'src/PSNetRules.Config.psm1'
$copiedConfig = Join-Path $workRoot 'src/PSNetRules.Config.psm1'
$currentConfig = Get-Content -LiteralPath $sourceConfig -Raw
$staleConfig = [regex]::Replace($currentConfig,
    '(?s)function Read-NRJsonFile \{.*?\n\}\n(?=# Setting name)', '')
$staleConfig = $staleConfig.Replace('Read-NRJsonFile, ', '')
if ($staleConfig -eq $currentConfig -or
    $staleConfig -match 'function Read-NRJsonFile') {
    throw 'Could not derive the stale Config module mechanically.'
}

function Write-StaleConfig {
    [System.IO.File]::WriteAllText($copiedConfig, $staleConfig,
        [System.Text.UTF8Encoding]::new($false))
}

try {
    $null = New-Item -ItemType Directory -Path (Join-Path $workRoot 'src') `
        -Force
    Copy-Item -LiteralPath (Join-Path $repositoryRoot 'PSNetRules.ps1'),
    (Join-Path $repositoryRoot 'Measure-Performance.ps1') `
        -Destination $workRoot
    Copy-Item -Path (Join-Path $repositoryRoot 'src/*') `
        -Destination (Join-Path $workRoot 'src')

    $sessionPath = Join-Path $workRoot 'Invoke-StaleSession.ps1'
    @'
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $RepositoryRoot,
    [Parameter(Mandatory)] [string] $WorkRoot,
    [Parameter(Mandatory)] [ValidateSet('MeasureInit', 'Validate')]
    [string] $Mode
)
$ErrorActionPreference = 'Stop'
$copiedConfig = Join-Path $WorkRoot 'src/PSNetRules.Config.psm1'
Import-Module $copiedConfig -DisableNameChecking
Copy-Item -LiteralPath (Join-Path $RepositoryRoot `
        'src/PSNetRules.Config.psm1') -Destination $copiedConfig -Force
$configDir = Join-Path $WorkRoot 'config'
if ($Mode -eq 'MeasureInit') {
    & (Join-Path $WorkRoot 'Measure-Performance.ps1') -RuleCount 4
    & (Join-Path $WorkRoot 'PSNetRules.ps1') init -ConfigDir $configDir
} else {
    & (Join-Path $WorkRoot 'PSNetRules.ps1') validate -ConfigDir $configDir
}
'@ | Set-Content -LiteralPath $sessionPath -Encoding utf8NoBOM

    foreach ($mode in 'MeasureInit', 'Validate') {
        Write-StaleConfig
        & $pwshPath -NoProfile -File $sessionPath `
            -RepositoryRoot $repositoryRoot -WorkRoot $workRoot -Mode $mode
        if ($LASTEXITCODE -ne 0) {
            throw "Stale-session check failed in $mode mode with exit code $LASTEXITCODE."
        }
    }
    'Measure-Performance.ps1, init, and validate run after a stale Config module was loaded at the same path'
} finally {
    Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction Ignore
}
