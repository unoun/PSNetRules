# Command dispatch (spec section 14); exit 0/1/2 = ok/attention/error.
Set-StrictMode -Version Latest
$script:NRJsonDepth = 8
foreach ($moduleName in 'Config', 'Policy', 'Records', 'Provider', 'Capture',
    'Report', 'Garbage', 'Query', 'Backup', 'Declaration') {
    Import-Module (Join-Path $PSScriptRoot "PSNetRules.$moduleName.psm1") -DisableNameChecking -Force -Global
}
function Get-NRState {
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [object] $Path)
    $userPolicies = Read-NRPolicyFile -Path $Path.Policies -Optional
    $disabledIds = @($userPolicies['disabledDefaultIds'])
    $defaults = Get-NRDefaultPolicy
    [pscustomobject]@{ Path = $Path; DefaultPolicy = $defaults; DisabledIds = $disabledIds
        Policy        = Merge-NRPolicy -UserPolicy $userPolicies -DefaultPolicy $defaults -DisabledDefaultId $disabledIds
        Declaration   = Read-NRDeclarationFile -Path $Path.Declarations
        Settings      = Read-NRSettingsFile -Path $Path.Settings
        Snapshot      = Read-NRJsonFile -Path $Path.Snapshot -Optional
        RecordSummary = Get-NRRecordSummary -Record @(Read-NRRecord -Path $Path.Records)
    }
}
function New-NRResult {
    # Text output, or JSON of -Data when -Json is set.
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [int] $ExitCode,
        [AllowEmptyString()] [string] $Output = '',
        [bool] $Json = $false, [AllowNull()] [object] $Data = $null)
    if ($Json) { $Output = $Data | ConvertTo-Json -Depth $script:NRJsonDepth }
    [pscustomobject]@{ ExitCode = $ExitCode; Output = $Output }
}
function Initialize-NRConfig {
    # Default policies are referenced, never copied.
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [object] $Path)
    if ($PSCmdlet.ShouldProcess($Path.ConfigDir, 'Initialize configuration')) {
        $null = New-Item -ItemType Directory -Path $Path.ConfigDir -Force
        if (-not (Test-Path -LiteralPath $Path.Declarations)) {
            Write-NRAtomicFile -Path $Path.Declarations -Content (
                [ordered]@{ deviations = @(); accepted = @(); profiles = @()
                    nrpt = @(); dynamicKeywords = @()
                } | ConvertTo-Json)
        }
    }
    "Initialized $($Path.ConfigDir)"
}
function Invoke-NRCaptureCommand {
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [hashtable] $Ctx)
    $state = $Ctx.State; $path = $Ctx.Path; $opt = $Ctx.Options
    $inventory = if ($opt.InventoryCommand.Count -gt 0) {
        Get-NRInventory -Command $opt.InventoryCommand
    } else { Get-NRInventory }
    $declarationHash = ''
    if (Test-Path -LiteralPath $path.Declarations) {
        $declarationHash = Get-NRHash -Text (Get-Content -LiteralPath $path.Declarations -Raw -ErrorAction Stop)
    }
    $captured = Invoke-NRCapture -Inventory $inventory -Policy $state.Policy `
        -ConfigPath $path -DeclarationHash $declarationHash -ManualFullCheck:$opt.Full `
        -DeclaredDeviation @(Get-NRDeclarationSection -Declaration $state.Declaration -Kind deviation) `
        -FullCheckIntervalDays $state.Settings.FullCheckIntervalDays -WhatIf:$WhatIfPreference
    $removed = @(Invoke-NRBackupRetention -BackupDir $path.BackupDir -Settings $state.Settings -WhatIf:$WhatIfPreference)
    $compaction = Invoke-NRRecordCompaction -Path $path.Records `
        -ThresholdBytes $state.Settings.RecordsCompactionThresholdBytes `
        -WhatIf:$WhatIfPreference
    $counts = $captured.Snapshot.classCounts
    $summary = foreach ($key in $counts.Keys) { "$key=$($counts[$key])" }
    New-NRResult 0 ("Captured $(@($captured.Snapshot['rules']).Count) rules " +
        "($($summary -join ' ')); fullCheck=$($captured.FullCheck.Due); " +
        "expiredBackupsRemoved=$($removed.Count); " +
        "recordsCompacted=$($compaction.Compacted)")
}
function Invoke-NRReportCommand {
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [hashtable] $Ctx)
    $state = $Ctx.State
    if ($Ctx.Command -eq 'garbage') {
        $accepted = Get-NRAcceptedKey -Declaration $state.Declaration
        $items = @(Get-NRGarbage -Snapshot $state.Snapshot `
                -AcceptedKey $accepted `
                -Match (ConvertFrom-NRSearchText -Text $Ctx.Options.Match))
        New-NRResult $(if ($items.Count -gt 0) { 1 } else { 0 }) `
            -Json $Ctx.Options.Json -Data $items `
            -Output (Format-NRGarbage -Item $items -Commands:$Ctx.Options.Commands)
        return
    }
    $report = Get-NRReport -Snapshot $state.Snapshot `
        -Declaration $state.Declaration -RecordSummary $state.RecordSummary
    New-NRResult $report.ExitCode -Json $Ctx.Options.Json -Data $report `
        -Output (Format-NRReport $report)
}
function Invoke-NRExplainCommand {
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [hashtable] $Ctx)
    $state = $Ctx.State; $opt = $Ctx.Options
    if (-not $opt.Name) { throw 'explain requires a rule Name.' }
    $explain = Get-NRExplain -Snapshot $state.Snapshot `
        -Policy $state.Policy -Declaration $state.Declaration `
        -RecordSummary $state.RecordSummary -Name $opt.Name
    New-NRResult $(if ($explain.Found) { 0 } else { 1 }) `
    ($explain | ConvertTo-Json -Depth $script:NRJsonDepth)
}
function Invoke-NRValidateCommand {
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [hashtable] $Ctx)
    $state = $Ctx.State
    $validation = Test-NRConfiguration -Policy $state.Policy `
        -DefaultPolicy $state.DefaultPolicy -DisabledDefaultId $state.DisabledIds `
        -Declaration $state.Declaration
    $errors = @($validation.Errors + $state.Settings.Errors)
    $lines = @($errors | ForEach-Object { "ERROR: $_" }) +
    @($validation.Warnings | ForEach-Object { "WARNING: $_" })
    if ($lines.Count -eq 0) { $lines = @('Configuration is valid.') }
    $valid = $errors.Count -eq 0
    New-NRResult $(if ($valid) { 0 } else { 1 }) -Json $Ctx.Options.Json `
        -Data ([pscustomobject]@{ Errors = $errors
            Warnings = $validation.Warnings; Valid = $valid
        }) -Output ($lines -join "`n")
}
function Invoke-NRPolicyCommand {
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [hashtable] $Ctx)
    $changed = @(Get-NRPolicyChange -Snapshot $Ctx.State.Snapshot `
            -Policy $Ctx.State.Policy)
    $lines = foreach ($item in $changed) {
        "$($item.Name): $($item.FromDisposition) ($($item.FromPolicy)) -> $($item.ToDisposition) ($($item.ToPolicy)); class $($item.Class) -> $($item.ToClass)"
    }
    New-NRResult 0 -Json $Ctx.Options.Json -Data $changed `
        -Output $(if ($lines) { $lines -join "`n" } else { 'No disposition or class changes.' })
}
function Invoke-NRSearchCommand {
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [hashtable] $Ctx)
    $found = @(Search-NRRule -Snapshot $Ctx.State.Snapshot `
            -Match $Ctx.Options.Match)
    $lines = foreach ($rule in $found) {
        "$($rule.name) [$($rule.class)/$($rule.disposition)] $($rule.direction) $($rule.protocol) $($rule.localPort) $($rule.program)"
    }
    New-NRResult 0 -Json $Ctx.Options.Json -Data $found `
        -Output $(if ($lines) { $lines -join "`n" } else { 'No matching rules.' })
}
function Invoke-NRBackupCommand {
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [hashtable] $Ctx)
    $state = $Ctx.State; $path = $Ctx.Path; $opt = $Ctx.Options
    $snapshot = $state.Snapshot
    $accepted = Get-NRAcceptedKey -Declaration $state.Declaration
    $garbageNames = if ($opt.Garbage) {
        @(Get-NRGarbage -Snapshot $snapshot -AcceptedKey $accepted |
                Where-Object { $_.Command -or $_.Reason -like 'Duplicate instance:*' } |
                ForEach-Object { $_.Name })
    } else { @() }
    $rules = @(Select-NRBackupRule -Snapshot $snapshot `
            -Name @($opt.Name | Where-Object { $_ }) -TemplateKey $opt.TemplateKey `
            -GarbageName $garbageNames `
            -Match (ConvertFrom-NRSearchText -Text $opt.Match))
    $written = Export-NRBackup -BackupDir $path.BackupDir -Rule $rules -WhatIf:$WhatIfPreference
    $removed = @(Invoke-NRBackupRetention -BackupDir $path.BackupDir -Settings $state.Settings -WhatIf:$WhatIfPreference)
    New-NRResult 0 ("Backed up $($rules.Count) rules to $written; " +
        "expiredBackupsRemoved=$($removed.Count)")
}
function Invoke-NRDeclareCommand {
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [hashtable] $Ctx)
    $opt = $Ctx.Options
    $inputText = $opt.DeclarationInput
    if ($opt.InputFile) { $inputText = Get-Content -LiteralPath $opt.InputFile -Raw -ErrorAction Stop }
    if (-not $inputText) { $inputText = [Console]::In.ReadToEnd() }
    $output = Invoke-NRDeclare -Path $Ctx.Path.Declarations `
        -InputText $inputText `
        -PolicyId @(@($Ctx.State.Policy['classDefinitions']) + @($Ctx.State.Policy['dispositionOverrides']) | ForEach-Object { $_.id }) `
        -WhatIf:$WhatIfPreference
    New-NRResult 0 $output
}
# One table per command: allowed options and help usage. Handler names
# follow Invoke-NR<Command>Command, except garbage shares report's.
$script:NRCommand = [ordered]@{
    init     = @{ Options = @('WhatIf'); Usage = 'init [-WhatIf]' }
    capture  = @{ Options = @('Full', 'WhatIf', 'InventoryCommand'); Usage = 'capture [-Full] [-WhatIf]' }
    report   = @{ Options = @('Json'); Usage = 'report [-Json]' }
    garbage  = @{ Options = @('Match', 'Commands', 'Json'); Usage = 'garbage [-Match <predicate>] [-Commands] [-Json]' }
    explain  = @{ Options = @('Name'); Usage = 'explain -Name <ruleName>' }
    validate = @{ Options = @('Json'); Usage = 'validate [-Json]' }
    policy   = @{ Options = @('Json'); Usage = 'policy [-Json]' }
    backup   = @{ Options = @('Name', 'TemplateKey', 'Garbage', 'Match', 'WhatIf'); Usage = 'backup [-Name <ruleName>] [-TemplateKey <key>] [-Garbage] [-Match <predicate>] [-WhatIf]' }
    search   = @{ Options = @('Match', 'Json'); Usage = 'search [-Match <predicate>] [-Json]' }
    declare  = @{ Options = @('InputFile', 'WhatIf', 'DeclarationInput'); Usage = 'declare [-InputFile <path>] [-WhatIf]' }
}
$script:NRHelpText = (@('Usage: PSNetRules.ps1 <command> [options]', 'Commands:') +
    @($script:NRCommand.Values | ForEach-Object { "  $($_.Usage)" }) +
    @('Common option: -ConfigDir <path> (all commands)',
        'Exit codes: 0 = nothing needs attention, 1 = attention items, 2 = error.')) -join "`n"
function Invoke-NRCommand {
    [CmdletBinding(SupportsShouldProcess)] param(
        [AllowEmptyString()] [string] $Command = '', [AllowEmptyString()] [string] $ConfigDir = '',
        [AllowEmptyString()] [string] $Name = '', [AllowEmptyString()] [string] $Match = '',
        [AllowEmptyString()] [string] $TemplateKey = '', [switch] $Json, [switch] $Full,
        [switch] $Commands, [switch] $Garbage,
        [AllowEmptyString()] [string] $InputFile = '',
        [AllowEmptyString()] [string] $DeclarationInput = '', [hashtable] $InventoryCommand = @{})
    if (-not $Command) { return New-NRResult 0 $script:NRHelpText }
    if (-not $script:NRCommand.Contains($Command)) {
        return New-NRResult 2 "Unknown command '$Command'.`n`n$script:NRHelpText"
    }
    $options = @{ Name = $Name; Match = $Match; TemplateKey = $TemplateKey
        Json = [bool]$Json; Full = [bool]$Full; Commands = [bool]$Commands
        Garbage = [bool]$Garbage; WhatIf = [bool]$WhatIfPreference
        InventoryCommand = $InventoryCommand; InputFile = $InputFile
        DeclarationInput = $DeclarationInput
    }
    foreach ($key in $options.Keys) {
        $value = $options[$key]
        $specified = if ($value -is [hashtable]) { $value.Count -gt 0 } else { [bool]$value }
        if ($specified -and $key -notin $script:NRCommand[$Command].Options) {
            throw "Option -$key is not valid for command '$Command'."
        }
    }
    $path = Get-NRConfigPath -ConfigDir (Resolve-NRConfigDir -ConfigDir $ConfigDir)
    $mutating = $Command -in 'init', 'capture', 'backup', 'declare'
    $lock = $null
    if ($mutating -and -not $WhatIfPreference) { $lock = Enter-NRConfigLock -Path $path.Lock }
    try {
        if ($Command -eq 'init') {
            New-NRResult 0 (Initialize-NRConfig -Path $path -WhatIf:$WhatIfPreference); return
        }
        $state = Get-NRState -Path $path
        if ($Command -in 'report', 'garbage', 'explain', 'policy', 'search',
            'backup' -and -not $state.Snapshot) {
            throw 'No snapshot yet: run capture first.'
        }
        $ctx = @{ Command = $Command; Path = $path; State = $state
            Options = $options
        }
        $handler = @{ garbage = 'Invoke-NRReportCommand' }[$Command] ??
        "Invoke-NR$($Command.Substring(0, 1).ToUpperInvariant())$($Command.Substring(1))Command"
        & $handler -Ctx $ctx -WhatIf:$WhatIfPreference
    } finally { $null = ${lock}?.Dispose() }
}
Export-ModuleMember -Function Initialize-NRConfig, Invoke-NRCommand
