# Rule classification by predicate (spec section 2), anomaly detection for
# ignored classes (section 3.2), and report severity (section 11).
# Classification is a descriptive label for reporting and garbage signals;
# the disposition itself is decided by policy data, not by this module.
Set-StrictMode -Version Latest

$script:NRGuidPattern = '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$'
$script:NRCapabilityPattern = '-(In|Out)-Allow-(AllCapabilities|ServerCapability)$'
$script:NRAbsolutePathPattern = '^[A-Za-z]:\\'

<#
.SYNOPSIS
    Classifies a firewall rule by predicate.
#>
function Get-NRRuleClass {
    [CmdletBinding()]
    [OutputType([string])]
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

<#
.SYNOPSIS
    Returns attributes that do not fit the claimed rule class.
#>
function Get-NRClassAnomaly {
    # Attributes that do not fit the class the name claims. Ignored classes
    # are still scanned: anyone can claim a capability-style name.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Class,
        [Parameter(Mandatory)] [hashtable] $Rule
    )
    $anomalies = [System.Collections.Generic.List[string]]::new()
    if ($Class -eq 'capability') {
        if ($Rule['program'] -match $script:NRAbsolutePathPattern) { $anomalies.Add('absolute-program') }
        if ($Rule['action'] -eq 'Block') { $anomalies.Add('block-action') }
        if ($Rule['localPort'] -and $Rule['localPort'] -ne 'Any') { $anomalies.Add('specific-port') }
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

<#
.SYNOPSIS
    Returns the report severity tier for a rule.
#>
function Get-NRSeverity {
    # Report tiers: attention (individual), summary (counts), none (silent).
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [string] $Disposition,
        [Parameter(Mandatory)] [bool] $Declared,
        [Parameter(Mandatory)] [bool] $IsNew
    )
    if ($Declared) { 'none'; return }
    if ($Disposition -eq 'ignore') { 'summary'; return }
    if ($Rule['direction'] -eq 'Inbound' -and $Rule['action'] -eq 'Allow' -and $IsNew) {
        'attention'; return
    }
    if ($Rule['program'] -eq 'Any' -and $Rule['direction'] -eq 'Inbound' -and $Rule['localPort'] -ne 'Any') {
        'attention'; return
    }
    'summary'
}

Export-ModuleMember -Function Get-NRRuleClass, Get-NRClassAnomaly, Get-NRSeverity
