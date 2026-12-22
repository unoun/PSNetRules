#requires -Version 7
<#
.SYNOPSIS
    One-shot real-machine check for PSNetRules. Read-only toward the OS: it enumerates, and writes only
    to a temporary directory and the result file. The real configuration
    directory is never touched.

.DESCRIPTION
    Run it twice and compare the two result files:

      1. Elevated (administrator) pwsh - the full check: environment,
         enumeration privilege probe, contract tests, unit tests,
         init/capture/report/garbage/explain/search/validate/policy/
         backup/declare against a temporary config directory, and
         classification counts.
      2. Normal (non-elevated) pwsh - the same script; steps that need
         elevation fail individually and are recorded, which is exactly
         the privilege split this check exists to establish.


.EXAMPLE
    pwsh -NoProfile -File .\contract-tests\Invoke-RealMachineCheck.ps1
#>
[CmdletBinding()]
param(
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
    } catch {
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

Write-CheckLog 'PSNetRules real-machine check'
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
    } catch { "OS caption: unavailable ($($_.Exception.Message))" }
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
    } catch { "git: unavailable ($($_.Exception.Message))" }
}

Invoke-CheckStep 'Enumeration privilege probe' {
    # Each enumeration on its own, so the admin and user runs together
    # show exactly which ones need elevation (spec section 15).
    $probe = [ordered]@{
        'Get-NetFirewallRule PersistentStore'    = {
            @(Get-NetFirewallRule -PolicyStore PersistentStore -All `
                    -ErrorAction Stop).Count }
        'Get-NetFirewallRule SystemDefaults'     = {
            @(Get-NetFirewallRule -PolicyStore SystemDefaults -All `
                    -ErrorAction Stop).Count }
        'Get-NetFirewallRule ActiveStore'        = {
            @(Get-NetFirewallRule -PolicyStore ActiveStore `
                    -ErrorAction Stop).Count }
        'Get-NetFirewallPortFilter'              = {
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
        'Get-DnsClientNrptRule'                  = {
            @(Get-DnsClientNrptRule -ErrorAction Stop).Count }
        'Get-NetFirewallDynamicKeywordAddress'   = {
            @(Get-NetFirewallDynamicKeywordAddress -All `
                    -PolicyStore PersistentStore -ErrorAction Stop).Count }
        'Get-AppxPackage -AllUsers'              = {
            @(Get-AppxPackage -AllUsers -ErrorAction Stop).Count }
        'Get-AppxPackage (current user)'         = {
            @(Get-AppxPackage -ErrorAction Stop).Count }
    }
    foreach ($name in $probe.Keys) {
        try {
            "$name`: OK, $(& $probe[$name]) items"
        } catch {
            "$name`: FAILED, $($_.Exception.Message)"
        }
    }
    try {
        $source = @(Get-NetFirewallRule -PolicyStore ActiveStore `
                -ErrorAction Stop |
                Group-Object { [string]$_.PolicyStoreSourceType } |
                ForEach-Object { "$($_.Name)=$($_.Count)" })
        "PolicyStoreSourceType values: $($source -join ', ')"
    } catch {
        "PolicyStoreSourceType values: unavailable ($($_.Exception.Message))"
    }
}

if ($isAdministrator) {
    Invoke-CheckStep 'Contract tests' {
        Invoke-CheckProcess -Argument @('-File',
            (Join-Path $PSScriptRoot 'Run-ContractTests.ps1'))
    }
} else {
    Invoke-CheckStep 'Contract tests' {
        'Skipped: contract tests require an elevated console.'
    }
}

if (-not $SkipUnitTests) {
    Invoke-CheckStep 'Unit tests' {
        Invoke-CheckProcess -Argument @('-File',
            (Join-Path $repositoryRoot 'tests/Run-UnitTests.ps1'))
    }
}

$cliPath = Join-Path $repositoryRoot 'PSNetRules.ps1'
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
    $module = Import-Module (Join-Path $repositoryRoot 'src/PSNetRules.psm1') `
        -Force -DisableNameChecking -PassThru
    $snapshotTable = Get-Content -LiteralPath (Join-Path $configDir 'snapshot.json') `
        -Raw | ConvertFrom-Json -AsHashtable
    $items = @(& $module {
            param($Snapshot) Get-NRGarbage -Snapshot $Snapshot
        } $snapshotTable)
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
        '-ConfigDir', $configDir)
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'backup',
        '-ConfigDir', $configDir, '-Garbage')
    $declareInput = Join-Path $workDir 'declare-input.json'
    '{"kind":"accepted","templateKey":"real-machine-check","signal":"inbound-allow"}' |
        Set-Content -LiteralPath $declareInput
    Invoke-CheckProcess -Argument @('-File', $cliPath, 'declare',
        '-ConfigDir', $configDir, '-InputFile', $declareInput, '-WhatIf')
}

Write-CheckLog ''
Write-CheckLog "finished: $(Get-Date -Format o)"
Write-CheckLog "result file: $OutputPath"
Write-CheckLog "temporary files kept for inspection: $workDir"
