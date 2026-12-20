# Rule classification by predicate (spec section 2), anomaly detection for
# ignored classes (section 3.2), and report severity (section 11).
Set-StrictMode -Version Latest
$script:NRGuidPattern = '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$'
$script:NRCapabilityPattern = '-(In|Out)-Allow-(AllCapabilities|ServerCapability)$'
$script:NRAbsolutePathPattern = '^[A-Za-z]:\\'
function Get-NRRuleClass {
    [CmdletBinding()] [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [bool] $InSystemDefaults,
        [AllowNull()] [AllowEmptyString()] [string] $Program,
        [AllowNull()] [AllowEmptyString()] [string] $Package
    )
    if ($InSystemDefaults) { 'inbox'; return }
    if ($Name -match $script:NRCapabilityPattern) { 'capability'; return }
    if ($Name.StartsWith('HNS Container Networking')) { 'hns'; return }
    if ($Name -match $script:NRGuidPattern) {
        if ($Package) { 'guid-package'; return }
        if ($Program -match $script:NRAbsolutePathPattern) { 'guid-program'; return }
    }
    'residual'
}
function Get-NRClassAnomaly {
    # Attributes that do not fit the class the name claims. Ignored classes
    # are still scanned: anyone can claim a capability-style name.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [string] $Class,
        [Parameter(Mandatory)] [hashtable] $Rule
    )
    $anomalies = [System.Collections.Generic.List[string]]::new()
    if ($Class -eq 'capability') {
        $check = [ordered]@{ 'absolute-program' = $Rule['program'] -match $script:NRAbsolutePathPattern
            'block-action' = $Rule['action'] -eq 'Block'
            'specific-port' = [bool]($Rule['localPort'] -and $Rule['localPort'] -ne 'Any')
            'unexpected-owner' = [string]$Rule['owner'] -notmatch '^(S-1-5-18|S-1-5-21-(\d+-){3}\d+|S-1-12-1-(\d+-)+\d+)$'
            'missing-package-family' = -not [string]$Rule['packageFamily'] }
        foreach ($name in $check.Keys) { if ($check[$name]) { $anomalies.Add($name) } }
    }
    if ($Class -eq 'guid-package' -and $Rule['program'] -ne 'Any') {
        $anomalies.Add('program-not-any')
    }
    # An HNS-named rule with no interface is only anomalous when nothing
    # else scopes it either. The ICS DNS rules, for example, legitimately
    # have InterfaceAlias Any while being scoped by program (svchost.exe)
    # and service (sharedaccess).
    if ($Class -eq 'hns' -and $Rule['interfaceAlias'] -eq 'Any' -and
        $Rule['program'] -eq 'Any' -and $Rule['service'] -eq 'Any') {
        $anomalies.Add('no-interface')
    }
    $anomalies.ToArray()
}
function Get-NRSeverity {
    # Report tiers: attention (individual), summary (counts), none (silent).
    [CmdletBinding()] [OutputType([string])]
    param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [string] $Disposition,
        [Parameter(Mandatory)] [bool] $Declared,
        [Parameter(Mandatory)] [bool] $IsNew
    )
    if ($Declared) { 'none'; return }
    if ($Disposition -eq 'ignore') { 'summary'; return }
    # Only an enabled Allow opens anything; a disabled or Block rule is
    # never attention, however broad its program and port are.
    $opens = $Rule['enabled'] -and $Rule['action'] -eq 'Allow' -and
        $Rule['direction'] -eq 'Inbound'
    if ($opens -and ($IsNew -or
            ($Rule['program'] -eq 'Any' -and $Rule['localPort'] -ne 'Any'))) {
        'attention'; return
    }
    'summary'
}
Export-ModuleMember -Function Get-NRRuleClass, Get-NRClassAnomaly, Get-NRSeverity