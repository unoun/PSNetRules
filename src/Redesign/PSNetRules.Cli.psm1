# Command dispatch for the redesign CLI (spec section 14). Exit codes:
# 0 = nothing needs attention, 1 = attention items, 2 = error.
Set-StrictMode -Version Latest
$script:NRJsonDepth = 8

foreach ($moduleName in 'Config', 'Policy', 'Records', 'Provider', 'Capture',
    'Report', 'Garbage', 'Query', 'Backup') {
    Import-Module (Join-Path $PSScriptRoot "PSNetRules.$moduleName.psm1") -DisableNameChecking
}

function Get-NRState {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Path)
    $userPolicies = @(); $disabledIds = @()
    if (Test-Path -LiteralPath $Path.Policies) {
        $parsed = Read-NRPolicyFile -Path $Path.Policies
        $userPolicies = @($parsed.Policies); $disabledIds = @($parsed.DisabledDefaultIds)
    }
    $defaults = @(Get-NRDefaultPolicy)
    $snapshot = $null
    if (Test-Path -LiteralPath $Path.Snapshot) {
        $snapshot = Get-Content -LiteralPath $Path.Snapshot -Raw -ErrorAction Stop | ConvertFrom-Json -AsHashtable
    }
    [pscustomobject]@{
        Path = $Path; DefaultPolicy = $defaults; DisabledIds = $disabledIds
        Policy = @(Merge-NRPolicy -UserPolicy $userPolicies -DefaultPolicy $defaults -DisabledDefaultId $disabledIds)
        Declaration = Read-NRDeclarationFile -Path $Path.Declarations
        Snapshot = $snapshot
        RecordSummary = Get-NRRecordSummary -Record @(Read-NRRecord -Path $Path.Records)
    }
}

function Assert-NRSnapshot {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $State)
    if (-not $State.Snapshot) { throw 'No snapshot yet: run capture first.' }
    $State.Snapshot
}

function New-NRResult {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [int] $ExitCode, [AllowEmptyString()] [string] $Output)
    [pscustomobject]@{ ExitCode = $ExitCode; Output = $Output }
}

function Initialize-NRConfig {
    # Default policies are referenced, never copied; init only creates
    # the directory and an empty declarations file.
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] [object] $Path)
    if ($PSCmdlet.ShouldProcess($Path.ConfigDir, 'Initialize configuration')) {
        $null = New-Item -ItemType Directory -Path $Path.ConfigDir -Force
        if (-not (Test-Path -LiteralPath $Path.Declarations)) {
            [ordered]@{ deviations = @(); accepted = @() } | ConvertTo-Json |
                Set-Content -LiteralPath $Path.Declarations -Encoding utf8
        }
    }
    "Initialized $($Path.ConfigDir)"
}

function Invoke-NRCommand {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string] $Command,
        [AllowEmptyString()] [string] $ConfigDir = '',
        [AllowEmptyString()] [string] $Name = '',
        [AllowEmptyString()] [string] $Match = '',
        [AllowEmptyString()] [string] $TemplateKey = '',
        [switch] $Json, [switch] $Full, [switch] $Commands,
        [switch] $DryRun, [switch] $Garbage,
        [hashtable] $InventoryCommand = @{}
    )
    $path = Get-NRConfigPath -ConfigDir (Resolve-NRConfigDir -ConfigDir $ConfigDir)
    if ($Command -eq 'init') {
        New-NRResult 0 (Initialize-NRConfig -Path $path -WhatIf:$WhatIfPreference)
        return
    }
    $state = Get-NRState -Path $path
    switch ($Command) {
        'capture' {
            $inventory = if ($InventoryCommand.Count -gt 0) {
                Get-NRInventory -Command $InventoryCommand } else { Get-NRInventory }
            $declarationHash = ''
            if (Test-Path -LiteralPath $path.Declarations) {
                $declarationHash = Get-NRHash -Text (Get-Content -LiteralPath $path.Declarations -Raw -ErrorAction Stop)
            }
            $captured = Invoke-NRCapture -Inventory $inventory -Policy $state.Policy `
                -ConfigPath $path -DeclarationHash $declarationHash -ManualFullCheck:$Full `
                -DeclaredDeviation $state.Declaration.Deviations -WhatIf:$WhatIfPreference
            $removed = @(Invoke-NRBackupRetention -BackupDir $path.BackupDir `
                    -Now ([DateTimeOffset]::Now) -WhatIf:$WhatIfPreference)
            $counts = $captured.Snapshot.classCounts
            $summary = foreach ($key in $counts.Keys) { "$key=$($counts[$key])" }
            New-NRResult 0 ("Captured $(@($captured.Snapshot['rules']).Count) rules " +
                "($($summary -join ' ')); fullCheck=$($captured.FullCheck.Due); " +
                "expiredBackupsRemoved=$($removed.Count)")
        }
        'report' {
            $report = Get-NRReport -Snapshot (Assert-NRSnapshot $state) `
                -Declaration $state.Declaration -RecordSummary $state.RecordSummary
            New-NRResult $report.ExitCode $(if ($Json) {
                    $report | ConvertTo-Json -Depth $script:NRJsonDepth } else { Format-NRReport $report })
        }
        'garbage' {
            $items = @(Get-NRGarbage -Snapshot (Assert-NRSnapshot $state))
            New-NRResult $(if ($items.Count -gt 0) { 1 } else { 0 }) $(if ($Json) {
                    $items | ConvertTo-Json -Depth $script:NRJsonDepth }
                else { Format-NRGarbage -Item $items -Commands:$Commands })
        }
        'explain' {
            if (-not $Name) { throw 'explain requires a rule Name.' }
            $explain = Get-NRExplain -Snapshot (Assert-NRSnapshot $state) `
                -Policy $state.Policy -Declaration $state.Declaration `
                -RecordSummary $state.RecordSummary -Name $Name
            New-NRResult $(if ($explain.Found) { 0 } else { 1 }) `
                ($explain | ConvertTo-Json -Depth $script:NRJsonDepth)
        }
        'validate' {
            $validation = Test-NRConfiguration -Policy $state.Policy `
                -DefaultPolicy $state.DefaultPolicy -DisabledDefaultId $state.DisabledIds `
                -Declaration $state.Declaration
            $lines = @($validation.Errors | ForEach-Object { "ERROR: $_" }) +
                @($validation.Warnings | ForEach-Object { "WARNING: $_" })
            if ($lines.Count -eq 0) { $lines = @('Configuration is valid.') }
            New-NRResult $(if ($validation.Valid) { 0 } else { 1 }) $(if ($Json) {
                    $validation | ConvertTo-Json -Depth $script:NRJsonDepth } else { $lines -join "`n" })
        }
        'policy' {
            if (-not $DryRun) { throw 'policy requires -DryRun.' }
            $changed = @(Get-NRPolicyDryRun -Snapshot (Assert-NRSnapshot $state) `
                    -Policy $state.Policy)
            $lines = foreach ($item in $changed) {
                "$($item.Name): $($item.FromDisposition) ($($item.FromPolicy)) -> " +
                    "$($item.ToDisposition) ($($item.ToPolicy))" }
            New-NRResult 0 $(if ($Json) { $changed | ConvertTo-Json -Depth $script:NRJsonDepth }
                elseif ($lines) { $lines -join "`n" } else { 'No disposition changes.' })
        }
        'backup' {
            $snapshot = Assert-NRSnapshot $state
            $garbageNames = if ($Garbage) {
                @(Get-NRGarbage -Snapshot $snapshot | Where-Object { $_.Command } |
                    ForEach-Object { $_.Name }) } else { @() }
            $rules = @(Select-NRBackupRule -Snapshot $snapshot `
                    -Name @($Name | Where-Object { $_ }) -TemplateKey $TemplateKey `
                    -GarbageName $garbageNames)
            $written = Export-NRBackup -BackupDir $path.BackupDir -Rule $rules `
                -Now ([DateTimeOffset]::Now) -WhatIf:$WhatIfPreference
            $removed = @(Invoke-NRBackupRetention -BackupDir $path.BackupDir `
                    -Now ([DateTimeOffset]::Now) -WhatIf:$WhatIfPreference)
            New-NRResult 0 ("Backed up $($rules.Count) rules to $written; " +
                "expiredBackupsRemoved=$($removed.Count)")
        }
        'search' {
            $found = @(Search-NRRule -Snapshot (Assert-NRSnapshot $state) -Match $Match)
            $lines = foreach ($rule in $found) {
                "$($rule.name) [$($rule.class)/$($rule.disposition)] " +
                    "$($rule.direction) $($rule.protocol) $($rule.localPort) $($rule.program)" }
            New-NRResult 0 $(if ($Json) { $found | ConvertTo-Json -Depth $script:NRJsonDepth }
                elseif ($lines) { $lines -join "`n" } else { 'No matching rules.' })
        }
        default { throw "Unknown command '$Command'." }
    }
}

Export-ModuleMember -Function Initialize-NRConfig, Invoke-NRCommand
