# Append-only capture records (spec section 8). State such as first-seen /
# last-seen and the last full check is derived by replaying records.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'PSNetRules.Config.psm1') -DisableNameChecking
$script:NRRecordSchemaVersion = 1
$script:NRKnownRecordTypes = @('capture', 'summary')
# Record field -> summary-state name; one table for replay and compaction.
$script:NRRecordField = [ordered]@{ timestamp = 'LastTimestamp'; osBuild = 'LastOsBuild'
    lastFullCheck = 'LastFullCheck'; policyHash = 'LastPolicyHash'
    declarationHash = 'LastDeclarationHash'; baselineHash = 'LastBaselineHash'
    externalKeys = 'LastExternalKeys'; classCounts = 'LastClassCounts'
}
function Add-NRRecord {
    [CmdletBinding(SupportsShouldProcess)] param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [hashtable] $Record
    )
    $line = [ordered]@{ schemaVersion = $script:NRRecordSchemaVersion }
    foreach ($key in $Record.Keys) { $line[$key] = $Record[$key] }
    $json = $line | ConvertTo-Json -Compress -Depth 8
    if ($PSCmdlet.ShouldProcess($Path, 'Append record')) {
        [System.IO.File]::AppendAllText($Path, $json + "`n",
            [System.Text.UTF8Encoding]::new($false))
    }
}
function Read-NRRecordLine {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
    foreach ($line in Get-Content -LiteralPath $Path -ErrorAction Stop) {
        if ($line.Trim()) {
            [pscustomobject]@{ Line = $line
                Record              = $line | ConvertFrom-Json -AsHashtable
            }
        }
    }
}
function Read-NRRecord {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    foreach ($entry in Read-NRRecordLine -Path $Path) {
        if ($entry.Record.type -in $script:NRKnownRecordTypes) {
            $entry.Record
        }
    }
}
function Merge-NRTemplateRecord {
    # Records are chronological: first occurrence sets FirstSeen, each
    # later occurrence moves LastSeen/Count/Class forward.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Templates,
        [Parameter(Mandatory)] [hashtable] $Template,
        [Parameter(Mandatory)] [string] $Timestamp
    )
    $firstSeen = $Template['firstSeen'] ?? $Timestamp
    $lastSeen = $Template['lastSeen'] ?? $Timestamp
    if (-not $Templates.ContainsKey($Template.key)) {
        $Templates[$Template.key] = [pscustomobject]@{
            Key = $Template.key; Class = $Template.class
            FirstSeen = $firstSeen; LastSeen = $lastSeen; Count = $Template.count
        }
    }
    $Templates[$Template.key].LastSeen = $lastSeen
    $Templates[$Template.key].Count = $Template.count
    $Templates[$Template.key].Class = $Template.class
}
function Update-NRLastValue {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Last,
        [Parameter(Mandatory)] [hashtable] $Item
    )
    # A null field records nothing: the previous value stands. That keeps
    # a summary with no external keys yet ($null) from erasing them.
    foreach ($field in $script:NRRecordField.Keys) {
        if ($Item.Contains($field) -and $null -ne $Item[$field]) {
            $Last[$script:NRRecordField[$field]] = $Item[$field]
        }
    }
    if ($Item['fullCheck']) { $Last.LastFullCheck = $Item.timestamp }
}
function Get-NRRecordSummary {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Record)
    $templates = @{}
    $result = [ordered]@{ Templates = $templates }
    foreach ($name in $script:NRRecordField.Values) { $result[$name] = $null }
    foreach ($item in $Record) {
        Update-NRLastValue -Last $result -Item $item
        foreach ($template in @($item.templates)) {
            Merge-NRTemplateRecord -Templates $templates -Template $template -Timestamp $item.timestamp
        }
    }
    [pscustomobject]$result
}
function Invoke-NRRecordCompaction {
    # Fold old capture records into one summary record, keeping the most
    # recent captures verbatim. The summary carries everything
    # Get-NRRecordSummary derives, including templates that no longer
    # appear, so derivation is unchanged by compaction. Unknown record
    # types are preserved verbatim. A threshold of 0 disables compaction.
    [CmdletBinding(SupportsShouldProcess)] param(
        [Parameter(Mandatory)] [string] $Path,
        [long] $ThresholdBytes = 8388608,
        [ValidateRange(0, 100000)] [int] $KeepRecent = 20
    )
    $result = [pscustomobject]@{ Compacted = $false; FoldedCount = 0 }
    if ($ThresholdBytes -le 0 -or -not (Test-Path -LiteralPath $Path) -or
        (Get-Item -LiteralPath $Path).Length -le $ThresholdBytes) {
        $result; return
    }
    $entries = @(Read-NRRecordLine -Path $Path)
    $captures = @($entries | Where-Object { $_.Record.type -eq 'capture' })
    if ($captures.Count -le $KeepRecent) { $result; return }
    $recent = @($captures | Select-Object -Last $KeepRecent)
    $folded = @($entries | Where-Object { $_ -notin $recent })
    $summary = Get-NRRecordSummary -Record @($folded | ForEach-Object {
            $_.Record } | Where-Object {
            $_.type -in $script:NRKnownRecordTypes })
    $summaryRecord = [ordered]@{ schemaVersion = $script:NRRecordSchemaVersion
        type                                   = 'summary'
    }
    foreach ($key in $script:NRRecordField.Keys) {
        $summaryRecord[$key] = $summary.($script:NRRecordField[$key])
    }
    $summaryRecord['templates'] = @($summary.Templates.Values | Sort-Object Key |
            ForEach-Object {
                [ordered]@{ key = $_.Key; class = $_.Class; count = $_.Count
                    firstSeen = $_.FirstSeen; lastSeen = $_.LastSeen
                } })
    $unknown = @($folded | Where-Object {
            $_.Record.type -notin $script:NRKnownRecordTypes } |
            ForEach-Object { $_.Line })
    $lines = @($summaryRecord | ConvertTo-Json -Compress -Depth 8) +
    $unknown + @($recent | ForEach-Object { $_.Line })
    if ($PSCmdlet.ShouldProcess($Path, 'Compact records')) {
        Write-NRAtomicFile -Path $Path -Content (($lines -join "`n") + "`n")
        $result.Compacted = $true
        $result.FoldedCount = $captures.Count - $KeepRecent
    }
    $result
}
Export-ModuleMember -Function Add-NRRecord, Read-NRRecord, Get-NRRecordSummary,
Invoke-NRRecordCompaction
