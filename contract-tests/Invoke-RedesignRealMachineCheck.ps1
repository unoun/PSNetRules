#requires -Version 7
<#
.SYNOPSIS
    One-shot real-machine check for the PSNetRules redesign (spec
    section 15). Read-only toward the OS: it enumerates, and writes only
    to a temporary directory and the result file. The real configuration
    directory is never touched.

.DESCRIPTION
    Run it twice and compare the two result files:

      1. Elevated (administrator) pwsh - the full check: environment,
         enumeration privilege probe, redesign contract tests, redesign
         unit tests, init/capture/report/garbage/explain/search/
         validate/policy -DryRun/backup against a temporary config
         directory, classification counts, and the one-time cross-check
         against the legacy implementation.
      2. Normal (non-elevated) pwsh - the same script; steps that need
         elevation fail individually and are recorded, which is exactly
         the privilege split this check exists to establish.

    The legacy cross-check is a migration-time, one-off comparison, not
    a permanent gate: it runs the legacy capture into the temporary
    directory (or reads -LegacySnapshotPath when given) and compares
    rule name sets with the redesign capture. It is removed together
    with the legacy implementation.

.EXAMPLE
    pwsh -NoProfile -File .\contract-tests\Invoke-RedesignRealMachineCheck.ps1
.EXAMPLE
    pwsh -NoProfile -File .\contract-tests\Invoke-RedesignRealMachineCheck.ps1 -LegacySnapshotPath C:\path\network-rules.snapshot.json
#>
[CmdletBinding()]
param(
    [string] $LegacySnapshotPath = '',
    [string] $OutputPath = '',
    [switch] $SkipUnitTests
)

$ErrorActionPreference = 'Continue'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$pwshPath = (Get-Process -Id $PID).Path
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
$isAdministrator = $principal.IsInRole(
    [System.Security.Principal.WindowsBuiltInRole]::Administrator)
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$role = if ($isAdministrator) { 'admin' } else { 'user' }
if (-not $OutputPath) {
    $OutputPath = Join-Path $repositoryRoot `
        "real-machine-check-$role-$stamp.txt"
}
$workDir = Join-Path ([System.IO.Path]::GetTempPath()) `
    "PSNetRules-RealMachineCheck-$role-$stamp"
New-Item -ItemType Directory -Path $workDir -Force | Out-Null
$configDir = Join-Path $workDir 'config'
$legacySnapshotInput = $LegacySnapshotPath

function Write-CheckLog {
    param([AllowEmptyString()] [string] $Text = '')
    Write-Information $Text -InformationAction Continue
    Add-Content -LiteralPath $OutputPath -Value $Text -Encoding utf8
}

function Invoke-CheckStep {
    param(
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [scriptblock] $Body
    )
    Write-CheckLog ''
    Write-CheckLog "=== $Name ==="
    try {
        $output = & $Body 2>&1 | Out-String -Width 200
        foreach ($line in ($output -split "`r?`n")) {
            Write-CheckLog $line.TrimEnd()
        }
    }
    catch {
        Write-CheckLog "FAILED: $($_.Exception.Message)"
    }
}

function Invoke-CheckProcess {
    # Runs pwsh as a child so exit codes are the CLI's real exit codes.
    param(
        [Parameter(Mandatory)] [string[]] $Argument,
        [int] $MaxLines = 0
    )
    $output = & $pwshPath -NoProfile @Argument 2>&1 | Out-String -Width 200
    $exitCode = $LASTEXITCODE
    $lines = @($output.TrimEnd() -split "`r?`n")
    if ($MaxLines -gt 0 -and $lines.Count -gt $MaxLines) {
        $lines = @($lines | Select-Object -First $MaxLines) +
            "... ($($lines.Count - $MaxLines) more lines omitted)"
    }
    foreach ($line in $lines) { Write-CheckLog $line }
    Write-CheckLog "exit code: $exitCode"
}

Write-CheckLog 'PSNetRules redesign real-machine check'
Write-CheckLog "started: $(Get-Date -Format o)"
Write-CheckLog "administrator: $isAdministrator"
Write-CheckLog "work directory: $workDir"
Write-CheckLog "result file: $OutputPath"

Invoke-CheckStep 'Environment' {
    "pwsh: $($PSVersionTable.PSVersion) ($pwshPath)"
    "OS: $([System.Environment]::OSVersion.VersionString)"
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        "OS caption: $($os.Caption) build $($os.BuildNumber)"
    }
    catch { "OS caption: unavailable ($($_.Exception.Message))" }
    foreach ($moduleName in 'Pester', 'NetSecurity', 'DnsClient',
        'PSScriptAnalyzer', 'PSComplexity') {
        $module = Get-Module -ListAvailable $moduleName |
            Sort-Object Version -Descending | Select-Object -First 1
        if ($module) { "$moduleName`: $($module.Version)" }
        else { "$moduleName`: not installed" }
    }
    "repository: $repositoryRoot"
    try {
        & git -C $repositoryRoot log --oneline -1 2>&1
        & git -C $repositoryRoot status -sb 2>&1
    }
    catch { "git: unavailable ($($_.Exception.Message))" }
}

Invoke-CheckStep 'Enumeration privilege probe' {
    # Each enumeration on its own, so the admin and user runs together
    # show exactly which ones need elevation (spec section 15).
    $probe = [ordered]@{
        'Get-NetFirewallRule PersistentStore' = {
            @(Get-NetFirewallRule -PolicyStore PersistentStore -All `
                    -ErrorAction Stop).Count }
        'Get-NetFirewallRule SystemDefaults'  = {
            @(Get-NetFirewallRule -PolicyStore SystemDefaults -All `
                    -ErrorAction Stop).Count }
        'Get-NetFirewallRule ActiveStore'     = {
            @(Get-NetFirewallRule -PolicyStore ActiveStore `
                    -ErrorAction Stop).Count }
        'Get-NetFirewallPortFilter'           = {
            @(Get-NetFirewallPortFilter -All -PolicyStore PersistentStore `
                    -ErrorAction Stop).Count }
        'Get-NetFirewallProfile PersistentStore' = {
            @(Get-NetFirewallProfile -PolicyStore PersistentStore `
                    -ErrorAction Stop).Count }
        'Get-NetFirewallProfile SystemDefaults'  = {
            @(Get-NetFirewallProfile -PolicyStore SystemDefaults `
                    -ErrorAction Stop).Count }
        'Get-NetFirewallProfile ActiveStore'     = {
            @(Get-NetFirewallProfile -PolicyStore ActiveStore `
                    -ErrorAction Stop).Count }
        'Get-DnsClientNrptRule'               = {
            @(Get-DnsClientNrptRule -ErrorAction Stop).Count }
        'Get-NetFirewallDynamicKeywordAddress' = {
            @(Get-NetFirewallDynamicKeywordAddress -All `
                    -PolicyStore PersistentStore -ErrorAction Stop).Count }
        'Get-AppxPackage -AllUsers'           = {
            @(Get-AppxPackage -AllUsers -ErrorAction Stop).Count }
        'Get-AppxPackage (current user)'      = {
            @(Get-AppxPackage -ErrorAction Stop).Count }
    }
    foreach ($name in $probe.Keys) {
        try {
            "$name`: OK, $(& $probe[$name]) items"
        }
        catch {
            "$name`: FAILED, $($_.Exception.Message)"
        }
    }
    try {
        $source = @(Get-NetFirewallRule -PolicyStore ActiveStore `
                -ErrorAction Stop |
            Group-Object { [string]$_.PolicyStoreSourceType } |
            ForEach-Object { "$($_.Name)=$($_.Count)" })
        "PolicyStoreSourceType values: $($source -join ', ')"
    }
    catch {
        "PolicyStoreSourceType values: unavailable ($($_.Exception.Message))"
    }
}

if ($isAdministrator) {
    Invoke-CheckStep 'Redesign contract tests' {
        Invoke-CheckProcess -Argument @('-File',
            (Join-Path $PSScriptRoot 'Run-RedesignContractTests.ps1'))
    }
}
else {
    Invoke-CheckStep 'Redesign contract tests' {
        'Skipped: contract tests require an elevated console.'
    }
}

if (-not $SkipUnitTests) {
    Invoke-CheckStep 'Redesign unit tests' {
        Invoke-CheckProcess -Argument @('-File',
            (Join-Path $repositoryRoot 'tests/Run-RedesignTests.ps1'))
    }
}

$cliPath = Join-Path $repositoryRoot 'PSNetRules.Next.ps1'
Invoke-CheckStep 'CLI init and capture (temporary config directory)' {
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'init',
        '-ConfigDir', $configDir)
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'capture',
        '-ConfigDir', $configDir)
}

$snapshotPath = Join-Path $configDir 'snapshot.json'
$snapshot = $null
if (Test-Path -LiteralPath $snapshotPath) {
    $snapshot = Get-Content -LiteralPath $snapshotPath -Raw |
        ConvertFrom-Json
}

Invoke-CheckStep 'Classification counts (reference counts in brackets)' {
    if (-not $snapshot) {
        'No snapshot was captured; see the capture step above.'
        return
    }
    # Reference counts for difference display only, not a pass/fail check:
    # the machine's rule set changes over time.
    $baseline = [ordered]@{
        inbox = 408; capability = 110; 'guid-package' = 35
        'guid-program' = 35; hns = 2; residual = 3
    }
    $total = 0
    $baselineTotal = 0
    foreach ($class in $baseline.Keys) {
        $count = [int]$snapshot.classCounts.$class
        $total += $count
        $baselineTotal += $baseline[$class]
        '{0}: {1} (baseline {2}, difference {3:+#;-#;0})' -f `
            $class, $count, $baseline[$class], ($count - $baseline[$class])
    }
    foreach ($property in $snapshot.classCounts.PSObject.Properties) {
        if ($property.Name -notin $baseline.Keys) {
            "$($property.Name): $($property.Value) (not in baseline)"
            $total += [int]$property.Value
        }
    }
    "total: $total (baseline $baselineTotal)"
    "externalRules: $(@($snapshot.externalRules).Count)"
    "profiles: $(@($snapshot.profiles).Count), activeProfiles: $(@($snapshot.activeProfiles).Count), nrpt: $(@($snapshot.nrpt).Count), dynamicKeywords: $(@($snapshot.dynamicKeywords).Count), packages: $(@($snapshot.packages).Count)"
    "fullCheck: $($snapshot.fullCheck), osBuild: $($snapshot.osBuild)"
}

Invoke-CheckStep 'Garbage signal counts' {
    # Counts by signal, so a flood of one signal (for example
    # package-family-missing) is visible without reading every line.
    if (-not $snapshot) { 'No snapshot; skipped.'; return }
    Import-Module (Join-Path $repositoryRoot 'src/Redesign/PSNetRules.Garbage.psm1') `
        -Force -DisableNameChecking
    $snapshotTable = Get-Content -LiteralPath (Join-Path $configDir 'snapshot.json') `
        -Raw | ConvertFrom-Json -AsHashtable
    $items = @(Get-NRGarbage -Snapshot $snapshotTable)
    "garbage candidates: $($items.Count)"
    foreach ($group in $items | Group-Object Signal | Sort-Object Name) {
        "  $($group.Name): $($group.Count)"
    }
}

Invoke-CheckStep 'CLI report, garbage, explain, search, validate, policy, backup, declare' {
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'report',
        '-ConfigDir', $configDir)
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'garbage',
        '-ConfigDir', $configDir)
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'garbage',
        '-ConfigDir', $configDir, '-Commands')
    if ($snapshot -and @($snapshot.rules).Count -gt 0) {
        $sampleName = [string]$snapshot.rules[0].name
        "explain sample rule: $sampleName"
        Invoke-CheckProcess -Argument @('-File', $cliPath, 'explain',
            '-ConfigDir', $configDir, '-Name', $sampleName)
    }
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'search',
        '-ConfigDir', $configDir, '-Match', 'direction=Inbound,enabled=true') `
        -MaxLines 20
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'validate',
        '-ConfigDir', $configDir)
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'policy',
        '-ConfigDir', $configDir, '-DryRun')
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'backup',
        '-ConfigDir', $configDir, '-Garbage')
    $declareInput = Join-Path $workDir 'declare-input.json'
    '{"kind":"accepted","templateKey":"real-machine-check"}' |
        Set-Content -LiteralPath $declareInput
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'declare',
        '-ConfigDir', $configDir, '-InputFile', $declareInput, '-WhatIf')
}

Invoke-CheckStep 'Legacy cross-check (one-time migration comparison)' {
    if (-not $snapshot) {
        'No redesign snapshot; cross-check skipped.'
        return
    }
    $legacySnapshot = $legacySnapshotInput
    if (-not $legacySnapshot) {
        if (-not $isAdministrator) {
            'Skipped: legacy capture needs elevation, or pass -LegacySnapshotPath.'
            return
        }
        $legacyDir = Join-Path $workDir 'legacy'
        New-Item -ItemType Directory -Path $legacyDir -Force | Out-Null
        Invoke-CheckProcess -Argument @('-File',
            (Join-Path $repositoryRoot 'PSNetRules.ps1'), 'capture',
            (Join-Path $legacyDir 'network-rules.json'))
        $legacySnapshot = Join-Path $legacyDir 'network-rules.snapshot.json'
    }
    if (-not (Test-Path -LiteralPath $legacySnapshot)) {
        "Legacy snapshot not found: $legacySnapshot"
        return
    }
    $legacy = Get-Content -LiteralPath $legacySnapshot -Raw |
        ConvertFrom-Json
    $legacyName = @($legacy.configuration.firewallRules |
        ForEach-Object { [string]$_.name })
    $newName = @($snapshot.rules | ForEach-Object { [string]$_.name })
    "legacy rules: $($legacyName.Count), redesign rules: $($newName.Count)"
    $onlyLegacy = @($legacyName | Where-Object { $_ -notin $newName })
    $onlyNew = @($newName | Where-Object { $_ -notin $legacyName })
    "only in legacy: $($onlyLegacy.Count)"
    $onlyLegacy | Select-Object -First 50 |
        ForEach-Object { "  legacy only: $_" }
    "only in redesign: $($onlyNew.Count)"
    $onlyNew | Select-Object -First 50 |
        ForEach-Object { "  redesign only: $_" }
    if ($onlyLegacy.Count -eq 0 -and $onlyNew.Count -eq 0) {
        'Rule name sets match.'
    }
}

Write-CheckLog ''
Write-CheckLog "finished: $(Get-Date -Format o)"
Write-CheckLog "result file: $OutputPath"
Write-CheckLog "temporary files kept for inspection: $workDir"
