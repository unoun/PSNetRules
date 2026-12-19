# Append-only capture records (spec section 8). State such as first-seen /
# last-seen and the last full check is derived by replaying records.
Set-StrictMode -Version Latest

$script:NRRecordSchemaVersion = 1
$script:NRKnownRecordTypes = @('capture')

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
        if ($item.fullCheck) { $last.FullCheck = $item.timestamp }
        if ($item.PSObject.Properties['externalKeys']) {
            $last.ExternalKeys = @($item.externalKeys)
        }
        foreach ($template in @($item.templates)) {
            if (-not $templates.ContainsKey($template.key)) {
                $templates[$template.key] = [pscustomobject]@{
                    Key = $template.key; Class = $template.class
                    FirstSeen = $item.timestamp; LastSeen = $item.timestamp
                    Count = $template.count }
            }
            $templates[$template.key].LastSeen = $item.timestamp
            $templates[$template.key].Count = $template.count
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

Export-ModuleMember -Function Add-NRRecord, Read-NRRecord, Get-NRRecordSummary
