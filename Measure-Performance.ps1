#requires -Version 7
<#
.SYNOPSIS
    Measures capture post-processing and report generation on a
    synthetic inventory (spec section 13).

.DESCRIPTION
    Builds a synthetic inventory of -RuleCount rules (default 600, the
    scale of a real machine) and times Get-NRSnapshot (classification,
    policy, template keys, deviation comparison) and Get-NRReport.
    Windows enumeration cost is not included; it is measured on the
    real machine. Exits 1 when a target is exceeded.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 100000)] [int] $RuleCount = 600,
    [double] $CaptureTargetSeconds = 5,
    [double] $ReportTargetSeconds = 2
)
$ErrorActionPreference = 'Stop'
$module = Import-Module (Join-Path $PSScriptRoot 'src/PSNetRules.psm1') `
    -DisableNameChecking -Force -PassThru
function Get-SyntheticRule {
    param([int] $Index)
    $name = switch ($Index % 4) {
        0 { "Inbox-Rule-$Index" }
        1 { "Contoso.App$Index`_abcS-1-5-18-Out-Allow-AllCapabilities" }
        2 { '{' + [guid]::NewGuid().ToString() + '}' }
        default { "Residual-$Index" }
    }
    @{
        name = $name; displayName = "Rule $Index"; group = ''
        enabled = $true; direction = if ($Index % 2) { 'Outbound' } else { 'Inbound' }
        action = 'Allow'; profile = @('Any'); owner = 'S-1-5-18'
        packageFamilyName = "Contoso.App$Index`_abc"
        program           = if ($Index % 4 -eq 2) { "C:\App$Index\app.exe" } else { 'Any' }
        package = ''; protocol = 'TCP'; localPort = @('443')
        remotePort = @('Any'); remoteAddress = @('Any')
        interfaceAlias = @('Any'); service = 'Any'
        fields            = [ordered]@{ Name = $name; Enabled = 'True'; Protocol = 'TCP' }
    }
}
$rules = @(0..($RuleCount - 1) | ForEach-Object { Get-SyntheticRule -Index $_ })
$inventory = @{
    capturedAt = [DateTimeOffset]::Now.ToString('o'); osBuild = '26100'
    rules          = $rules
    systemDefaults = @($rules | Where-Object { $_.name -like 'Inbox-*' })
    profiles = @(); activeProfiles = @(); nrpt = @(); dynamicKeywords = @()
    externalRules = @(); interfaces = @(); services = @(); hnsNetworks = @()
    packages       = @()
}
$policy = & $module { Get-NRDefaultPolicy }
$captureTime = Measure-Command {
    $script:snapshot = & $module {
        param($Inventory, $Policy)
        Get-NRSnapshot -Inventory $Inventory -Policy $Policy -FullCheck $true
    } $inventory $policy
}
$declaration = [pscustomobject]@{
    Deviations = @(); Accepted = @(); Profiles = @(); Nrpt = @()
    DynamicKeywords = @()
}
$reportTime = Measure-Command {
    $script:report = & $module {
        param($Snapshot, $Declaration)
        Get-NRReport -Snapshot $Snapshot -Declaration $Declaration `
            -RecordSummary $null
    } $script:snapshot $declaration
}
$captureSeconds = [math]::Round($captureTime.TotalSeconds, 3)
$reportSeconds = [math]::Round($reportTime.TotalSeconds, 3)
"rules=$RuleCount capturePostProcessing=${captureSeconds}s target=${CaptureTargetSeconds}s"
"rules=$RuleCount report=${reportSeconds}s target=${ReportTargetSeconds}s"
if ($captureSeconds -gt $CaptureTargetSeconds -or
    $reportSeconds -gt $ReportTargetSeconds) {
    exit 1
}
