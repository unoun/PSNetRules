# Append-only capture records (spec section 8). State such as first-seen /
# last-seen and the last full check is derived by replaying records.
# Unknown record types and unknown fields are skipped on read so the format
# can evolve; compaction is deferred until its threshold is decided.
Set-StrictMode -Version Latest

$script:NRRecordSchemaVersion = 1
$script:NRKnownRecordTypes = @('capture')

<#
.SYNOPSIS
    Appends one record to the JSONL record file.
#>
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
        Add-Content -LiteralPath $Path -Value $json -Encoding utf8
    }
}

<#
.SYNOPSIS
    Reads known records from the JSONL record file.
#>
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

<#
.SYNOPSIS
    Derives first-seen/last-seen state from capture records.
#>
function Get-NRRecordSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Record)
    $templates = @{}
    $lastFullCheck = $null
    $lastOsBuild = $null
    $lastPolicyHash = $null
    $lastDeclarationHash = $null
    $lastBaselineHash = $null
    $lastTimestamp = $null
    foreach ($item in $Record) {
        $lastOsBuild = $item.osBuild
        $lastTimestamp = $item.timestamp
        if ($item.PSObject.Properties['policyHash']) { $lastPolicyHash = $item.policyHash }
        if ($item.PSObject.Properties['declarationHash']) { $lastDeclarationHash = $item.declarationHash }
        if ($item.PSObject.Properties['baselineHash']) { $lastBaselineHash = $item.baselineHash }
        if ($item.fullCheck) { $lastFullCheck = $item.timestamp }
        foreach ($template in @($item.templates)) {
            if (-not $templates.ContainsKey($template.key)) {
                $templates[$template.key] = [pscustomobject]@{
                    Key       = $template.key
                    Class     = $template.class
                    FirstSeen = $item.timestamp
                    LastSeen  = $item.timestamp
                    Count     = $template.count
                }
            }
            $entry = $templates[$template.key]
            $entry.LastSeen = $item.timestamp
            $entry.Count = $template.count
        }
    }
    [pscustomobject]@{
        Templates           = $templates
        LastFullCheck       = $lastFullCheck
        LastOsBuild         = $lastOsBuild
        LastPolicyHash      = $lastPolicyHash
        LastDeclarationHash = $lastDeclarationHash
        LastBaselineHash    = $lastBaselineHash
        LastTimestamp       = $lastTimestamp
    }
}

Export-ModuleMember -Function Add-NRRecord, Read-NRRecord, Get-NRRecordSummary
