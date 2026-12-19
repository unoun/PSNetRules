# Report generation (spec sections 5, 11, 14): attention items shown
# individually, everything else as summary counts. Each attention item
# carries the next step as a declaration JSON snippet or a command string
# for the user to run manually; PSNetRules never changes OS state itself.
# Exit code: 0 = nothing needs attention, 1 = attention items, 2 = error
# (the CLI maps thrown errors to 2; Get-NRReport itself returns 0 or 1).
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'PSNetRules.Classify.psm1') -DisableNameChecking

<#
.SYNOPSIS
    Reads declarations.json into deviations and accepted keys.
#>
function Read-NRDeclarationFile {
    # Missing file means no declarations yet, not an error: init creates
    # the file, but report must still work before that.
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    $deviations = @()
    $accepted = @()
    if (Test-Path -LiteralPath $Path) {
        $parsed = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($parsed.PSObject.Properties['deviations']) { $deviations = @($parsed.deviations) }
        if ($parsed.PSObject.Properties['accepted']) { $accepted = @($parsed.accepted) }
    }
    [pscustomobject]@{ Deviations = $deviations; Accepted = $accepted }
}

function Get-NRAttentionItem {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [string] $Detail,
        [string] $Snippet = '',
        [string] $Command = ''
    )
    [pscustomobject]@{
        Kind    = $Kind
        Name    = $Name
        Detail  = $Detail
        Snippet = $Snippet
        Command = $Command
    }
}

function Get-NRDeviationItemForRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [AllowNull()] [object] $Declared
    )
    if ($Rule.deviation.EnabledDiffers -and -not $Declared) {
        $snippet = @{ policy = $Rule.policyId; name = $Rule.name; enabled = $Rule.enabled } |
            ConvertTo-Json -Compress
        Get-NRAttentionItem -Kind 'undeclared-deviation' -Name $Rule.name `
            -Detail "Enabled is $($Rule.enabled), baseline is $($Rule.deviation.BaselineEnabled)" `
            -Snippet $snippet `
            -Command "Set-NetFirewallRule -Name '$($Rule.name)' -Enabled $($Rule.deviation.BaselineEnabled)"
    }
    if ($Declared -and $Rule.enabled -ne $Declared.enabled) {
        Get-NRAttentionItem -Kind 'declared-deviation-not-realized' -Name $Rule.name `
            -Detail "Declared Enabled=$($Declared.enabled) but actual is $($Rule.enabled)" `
            -Command "Set-NetFirewallRule -Name '$($Rule.name)' -Enabled $($Declared.enabled)"
    }
    $otherFields = @($Rule.deviation.ChangedFields | Where-Object { $_ -ne 'Enabled' })
    if ($otherFields.Count -gt 0) {
        Get-NRAttentionItem -Kind 'undeclared-field-deviation' -Name $Rule.name `
            -Detail "Fields differ from baseline: $($otherFields -join ', ')"
    }
}

function Get-NRDeviationItem {
    [CmdletBinding()]
    param(
        # Untyped: [array]/[object[]] binding enumerates hashtable elements.
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Deviation
    )
    $declaredByName = @{}
    foreach ($item in $Deviation) { $declaredByName[$item.name] = $item }
    foreach ($rule in $Rules) {
        if ($rule.deviation) {
            Get-NRDeviationItemForRule -Rule $rule -Declared $declaredByName[$rule.name]
        }
    }
    $presentNames = @($Rules | ForEach-Object { $_.name })
    foreach ($item in $Deviation) {
        if ($item.name -notin $presentNames) {
            Get-NRAttentionItem -Kind 'orphan-declaration' -Name $item.name `
                -Detail 'Declared deviation target no longer exists; remove the declaration manually'
        }
    }
}

function Get-NRDuplicateItem {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules
    )
    $Rules = @($Rules)
    # Index loop: re-enumerating an untyped record array with foreach
    # after an earlier foreach over it drops duplicate references.
    $byTemplate = @{}
    for ($index = 0; $index -lt $Rules.Count; $index++) {
        $rule = $Rules[$index]
        if (-not $byTemplate.ContainsKey($rule.templateKey)) {
            $byTemplate[$rule.templateKey] = [System.Collections.Generic.List[object]]::new()
        }
        $byTemplate[$rule.templateKey].Add($rule)
    }
    foreach ($key in $byTemplate.Keys) {
        $group = $byTemplate[$key]
        if ($group.Count -gt 1) {
            Get-NRAttentionItem -Kind 'duplicate-template' -Name $group[0].name `
                -Detail "Template has $($group.Count) instances: $key"
        }
    }
}

function Get-NRRuleAttentionItem {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $AcceptedKey,
        [Parameter(Mandatory)] [hashtable] $TemplateFirstSeen,
        [Parameter(Mandatory)] [string] $CapturedAt
    )
    foreach ($anomaly in @($Rule.anomalies)) {
        Get-NRAttentionItem -Kind 'class-anomaly' -Name $Rule.name `
            -Detail "$($Rule.class) rule has anomalous attribute: $anomaly"
    }
    $declared = $Rule.templateKey -in $AcceptedKey
    $isNew = $TemplateFirstSeen.ContainsKey($Rule.templateKey) -and
        $TemplateFirstSeen[$Rule.templateKey] -eq $CapturedAt
    $severity = Get-NRSeverity -Rule $Rule -Disposition $Rule.disposition `
        -Declared $declared -IsNew $isNew
    if ($severity -eq 'attention') {
        $kind = if ($isNew) { 'new-inbound-allow' } else { 'any-program-port' }
        $snippet = @{ templateKey = $Rule.templateKey } | ConvertTo-Json -Compress
        Get-NRAttentionItem -Kind $kind -Name $Rule.name `
            -Detail "$($Rule.class) $($Rule.direction) $($Rule.protocol) port $($Rule.localPort) program $($Rule.program)" `
            -Snippet $snippet `
            -Command "Disable-NetFirewallRule -Name '$($Rule.name)'"
    }
}

function Get-NRRuleItem {
    [CmdletBinding()]
    param(
        # Untyped: [array]/[object[]] binding enumerates hashtable elements.
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $AcceptedKey,
        [Parameter(Mandatory)] [hashtable] $TemplateFirstSeen,
        [Parameter(Mandatory)] [string] $CapturedAt
    )
    foreach ($rule in $Rules) {
        Get-NRRuleAttentionItem -Rule $rule -AcceptedKey $AcceptedKey `
            -TemplateFirstSeen $TemplateFirstSeen -CapturedAt $CapturedAt
    }
    Get-NRDuplicateItem -Rules $Rules
}

<#
.SYNOPSIS
    Builds the report from a snapshot, declarations, and records.
#>
function Get-NRReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Snapshot,
        [Parameter(Mandatory)] [object] $Declaration,
        [AllowNull()] [object] $RecordSummary
    )
    $firstSeen = @{}
    if ($RecordSummary) {
        foreach ($key in $RecordSummary.Templates.Keys) {
            $firstSeen[$key] = $RecordSummary.Templates[$key].FirstSeen
        }
    }
    $acceptedKeys = @($Declaration.Accepted | ForEach-Object { $_.templateKey })
    $attention = @(
        Get-NRDeviationItem -Rules @($Snapshot['rules']) -Deviation $Declaration.Deviations
        Get-NRRuleItem -Rules @($Snapshot['rules']) -AcceptedKey $acceptedKeys `
            -TemplateFirstSeen $firstSeen -CapturedAt $Snapshot.capturedAt
    )
    $summary = [ordered]@{
        capturedAt   = $Snapshot.capturedAt
        fullCheck    = $Snapshot.fullCheck
        classCounts  = $Snapshot.classCounts
        ruleCount    = @($Snapshot['rules']).Count
        nrptCount    = @($Snapshot.nrpt).Count
        packageCount = @($Snapshot.packages).Count
    }
    [pscustomobject]@{
        Attention = $attention
        Summary   = [pscustomobject]$summary
        ExitCode  = if ($attention.Count -gt 0) { 1 } else { 0 }
    }
}

<#
.SYNOPSIS
    Formats a report as text.
#>
function Format-NRReport {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Report)
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add("Captured: $($Report.Summary.capturedAt)  Rules: $($Report.Summary.ruleCount)  FullCheck: $($Report.Summary.fullCheck)")
    $counts = foreach ($name in $Report.Summary.classCounts.Keys) {
        "$name=$($Report.Summary.classCounts[$name])"
    }
    $lines.Add("Classes: $($counts -join ' ')")
    if ($Report.Attention.Count -eq 0) {
        $lines.Add('Nothing needs attention.')
    }
    foreach ($item in $Report.Attention) {
        $lines.Add("[$($item.Kind)] $($item.Name)")
        $lines.Add("  $($item.Detail)")
        if ($item.Snippet) { $lines.Add("  Declare: $($item.Snippet)") }
        if ($item.Command) { $lines.Add("  Command: $($item.Command)") }
    }
    $lines -join "`n"
}

Export-ModuleMember -Function Read-NRDeclarationFile, Get-NRReport, Format-NRReport
