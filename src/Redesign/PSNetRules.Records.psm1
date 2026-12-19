# Append-only capture records (spec section 8). State such as first-seen /
# last-seen and the last full check is derived by replaying records.
Set-StrictMode -Version Latest

$script:NRRecordSchemaVersion = 1
$script:NRKnownRecordTypes = @('capture', 'summary')

function Add-NRRecord {
    [CmdletBinding(SupportsShouldProcess)]
    param(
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
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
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
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Templates,
        [Parameter(Mandatory)] [object] $Template,
        [Parameter(Mandatory)] [string] $Timestamp
    )
    $firstSeen = if ($Template.PSObject.Properties['firstSeen']) {
        $Template.firstSeen } else { $Timestamp }
    $lastSeen = if ($Template.PSObject.Properties['lastSeen']) {
        $Template.lastSeen } else { $Timestamp }
    if (-not $Templates.ContainsKey($Template.key)) {
        $Templates[$Template.key] = [pscustomobject]@{
            Key = $Template.key; Class = $Template.class
            FirstSeen = $firstSeen; LastSeen = $lastSeen; Count = $Template.count }
    }
    $Templates[$Template.key].LastSeen = $lastSeen
    $Templates[$Template.key].Count = $Template.count
    $Templates[$Template.key].Class = $Template.class
}

function Get-NRRecordSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Record)
    $templates = @{}
    $last = @{ FullCheck = $null; OsBuild = $null; PolicyHash = $null
        DeclarationHash = $null; BaselineHash = $null; Timestamp = $null
        # $null means no capture has recorded external keys yet (including
        # records written before externalKeys existed, which only carry
        # externalNames). Report treats that as a first capture and does
        # not flag anything as new.
        ExternalKeys = $null }
    foreach ($item in $Record) {
        $last.OsBuild = $item.osBuild; $last.Timestamp = $item.timestamp
        foreach ($field in 'policyHash', 'declarationHash', 'baselineHash') {
            if ($item.PSObject.Properties[$field]) {
                $last[$field[0].ToString().ToUpper() + $field.Substring(1)] = $item.$field
            }
        }
        if ($item.PSObject.Properties['fullCheck'] -and $item.fullCheck) {
            $last.FullCheck = $item.timestamp
        }
        if ($item.PSObject.Properties['lastFullCheck'] -and
            $item.lastFullCheck) {
            $last.FullCheck = $item.lastFullCheck
        }
        if ($item.PSObject.Properties['externalKeys'] -and
            $null -ne $item.externalKeys) {
            $last.ExternalKeys = @($item.externalKeys)
        }
        foreach ($template in @($item.templates)) {
            Merge-NRTemplateRecord -Templates $templates `
                -Template $template -Timestamp $item.timestamp
        }
    }
    [pscustomobject]@{
        Templates = $templates; LastFullCheck = $last.FullCheck
        LastOsBuild = $last.OsBuild; LastPolicyHash = $last.PolicyHash
        LastDeclarationHash = $last.DeclarationHash
        LastBaselineHash = $last.BaselineHash; LastTimestamp = $last.Timestamp
        LastExternalKeys = $last.ExternalKeys
    }
}

function ConvertTo-NRSummaryRecord {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Summary)
    [ordered]@{
        schemaVersion = $script:NRRecordSchemaVersion; type = 'summary'
        timestamp = $Summary.LastTimestamp; osBuild = $Summary.LastOsBuild
        lastFullCheck = $Summary.LastFullCheck
        policyHash = $Summary.LastPolicyHash
        declarationHash = $Summary.LastDeclarationHash
        baselineHash = $Summary.LastBaselineHash
        externalKeys = $Summary.LastExternalKeys
        templates = @($Summary.Templates.Values | Sort-Object Key | ForEach-Object {
                [ordered]@{ key = $_.Key; class = $_.Class; count = $_.Count
                    firstSeen = $_.FirstSeen; lastSeen = $_.LastSeen } })
    }
}

function Invoke-NRRecordCompaction {
    # Fold old capture records into one summary record, keeping the most
    # recent captures verbatim. The summary carries everything
    # Get-NRRecordSummary derives, including templates that no longer
    # appear, so derivation is unchanged by compaction. Unknown record
    # types are preserved verbatim. A threshold of 0 disables compaction.
    [CmdletBinding(SupportsShouldProcess)]
    param(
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
        $directory = Split-Path -Parent $Path
        $temp = Join-Path $directory ('.tmp-' + [guid]::NewGuid().ToString('N'))
        try {
            [System.IO.File]::WriteAllText($temp, ($lines -join "`n") + "`n",
                [System.Text.UTF8Encoding]::new($false))
            [System.IO.File]::Move($temp, $Path, $true)
        }
        finally { Remove-Item -LiteralPath $temp -Force -ErrorAction Ignore }
        $result.Compacted = $true
        $result.FoldedCount = $captures.Count - $KeepRecent
    }
    $result
}

Export-ModuleMember -Function Add-NRRecord, Read-NRRecord, Get-NRRecordSummary,
    Invoke-NRRecordCompaction
