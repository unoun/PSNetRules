# Append-only capture records (spec section 8). State such as first-seen /
# last-seen and the last full check is derived by replaying records.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'PSNetRules.Config.psm1') -DisableNameChecking
$script:NRRecordSchemaVersion = 1
$script:NRKnownRecordTypes = @('capture', 'summary')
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
function Read-NRRecord {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    foreach ($line in Get-Content -LiteralPath $Path -ErrorAction Stop) {
        if (-not $line.Trim()) { continue }
        $parsed = $line | ConvertFrom-Json
        if ($parsed.type -notin $script:NRKnownRecordTypes) { continue }
        $parsed
    }
}
function Merge-NRTemplateRecord {
    # Records are chronological: first occurrence sets FirstSeen, each
    # later occurrence moves LastSeen/Count/Class forward.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Templates,
        [Parameter(Mandatory)] [object] $Template,
        [Parameter(Mandatory)] [string] $Timestamp
    )
    $firstSeen = if ($Template.PSObject.Properties['firstSeen']) {
        $Template.firstSeen
    } else { $Timestamp }
    $lastSeen = if ($Template.PSObject.Properties['lastSeen']) {
        $Template.lastSeen
    } else { $Timestamp }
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
        [Parameter(Mandatory)] [hashtable] $Last,
        [Parameter(Mandatory)] [object] $Item
    )
    $Last.OsBuild = $Item.osBuild; $Last.Timestamp = $Item.timestamp
    foreach ($field in 'policyHash', 'declarationHash', 'baselineHash') {
        if ($Item.PSObject.Properties[$field]) {
            $Last[$field[0].ToString().ToUpper() + $field.Substring(1)] = $Item.$field
        }
    }
    if ($Item.PSObject.Properties['fullCheck'] -and $Item.fullCheck) {
        $Last.FullCheck = $Item.timestamp
    }
    if ($Item.PSObject.Properties['lastFullCheck'] -and $Item.lastFullCheck) {
        $Last.FullCheck = $Item.lastFullCheck
    }
    if ($Item.PSObject.Properties['externalKeys'] -and
        $null -ne $Item.externalKeys) { $Last.ExternalKeys = @($Item.externalKeys) }
    if ($Item.PSObject.Properties['classCounts'] -and $Item.classCounts) {
        $Last.ClassCounts = @{}; $Item.classCounts.PSObject.Properties | ForEach-Object { $Last.ClassCounts[$_.Name] = $_.Value }
    }
}
function Get-NRRecordSummary {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Record)
    $templates = @{}
    $last = @{ FullCheck = $null; OsBuild = $null; PolicyHash = $null
        DeclarationHash = $null; BaselineHash = $null; Timestamp = $null
        # $null: no capture has recorded external keys yet; report
        # treats that as a first capture and flags nothing as new.
        ExternalKeys = $null; ClassCounts = $null
    }
    foreach ($item in $Record) {
        Update-NRLastValue -Last $last -Item $item
        foreach ($template in @($item.templates)) {
            Merge-NRTemplateRecord -Templates $templates -Template $template -Timestamp $item.timestamp
        }
    }
    [pscustomobject]@{
        Templates = $templates; LastFullCheck = $last.FullCheck
        LastOsBuild = $last.OsBuild; LastPolicyHash = $last.PolicyHash
        LastDeclarationHash = $last.DeclarationHash
        LastBaselineHash = $last.BaselineHash; LastTimestamp = $last.Timestamp
        LastExternalKeys = $last.ExternalKeys; LastClassCounts = $last.ClassCounts
    }
}
function ConvertTo-NRSummaryRecord {
    [CmdletBinding()] param([Parameter(Mandatory)] [object] $Summary)
    [ordered]@{
        schemaVersion = $script:NRRecordSchemaVersion; type = 'summary'
        timestamp = $Summary.LastTimestamp; osBuild = $Summary.LastOsBuild
        lastFullCheck   = $Summary.LastFullCheck
        policyHash      = $Summary.LastPolicyHash
        declarationHash = $Summary.LastDeclarationHash
        baselineHash    = $Summary.LastBaselineHash
        externalKeys    = $Summary.LastExternalKeys
        classCounts     = $Summary.LastClassCounts
        templates       = @($Summary.Templates.Values | Sort-Object Key | ForEach-Object {
                [ordered]@{ key = $_.Key; class = $_.Class; count = $_.Count
                    firstSeen = $_.FirstSeen; lastSeen = $_.LastSeen
                } })
    }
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
    if ($ThresholdBytes -le 0 -or -not (Test-Path -LiteralPath $Path)) {
        $result
        return
    }
    if ((Get-Item -LiteralPath $Path).Length -le $ThresholdBytes) {
        $result
        return
    }
    $entries = @(
        foreach ($line in Get-Content -LiteralPath $Path -ErrorAction Stop) {
            if (-not $line.Trim()) { continue }
            $parsed = $line | ConvertFrom-Json
            [pscustomobject]@{ Line = $line; Record = $parsed }
        }
    )
    $captures = @($entries | Where-Object { $_.Record.type -eq 'capture' })
    if ($captures.Count -le $KeepRecent) { $result; return }
    $recent = @($captures | Select-Object -Last $KeepRecent)
    $folded = @($entries | Where-Object { $_ -notin $recent })
    $summary = Get-NRRecordSummary -Record @($folded | ForEach-Object {
            $_.Record } | Where-Object {
            $_.type -in $script:NRKnownRecordTypes })
    $summaryRecord = ConvertTo-NRSummaryRecord -Summary $summary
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
