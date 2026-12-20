# Template keys: rule identity independent of Name (spec section 4).
# Only pure-version path segments and the WindowsApps package full name are
Set-StrictMode -Version Latest
$script:NRVersionSegmentPattern = '^\d+(\.\d+){2,}$'
$script:NRWindowsAppsPattern = '^(?<prefix>.*\\WindowsApps\\)[^\\]+_(?:\d+(?:\.\d+){2,})_[^\\]+(?<rest>\\.*)$'
function ConvertTo-NRProgramTemplate {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Program)
    $expanded = [Environment]::ExpandEnvironmentVariables($Program)
    if ($expanded -match $script:NRWindowsAppsPattern) {
        $expanded = $Matches.prefix + '*' + $Matches.rest
    }
    $segments = $expanded -split '\\'
    $normalized = foreach ($segment in $segments) {
        if ($segment -match $script:NRVersionSegmentPattern) { '*' } else { $segment }
    }
    ($normalized -join '\').ToLowerInvariant()
}
function Get-NROwnerKind {
    # Owner is a matching condition; identity holds its category only.
    [CmdletBinding()] [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Owner)
    if (-not $Owner) { 'none'; return }
    if ($Owner -eq 'S-1-5-18') { 'system'; return }
    'user'
}
function Get-NRTemplateKey {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule)
    $target = switch ($Rule['class']) {
        'guid-program' { ConvertTo-NRProgramTemplate -Program $Rule['program'] }
        'capability' { ([string]$Rule['packageFamily']).ToLowerInvariant() }
        'guid-package' { ([string]$Rule['packageFamily']).ToLowerInvariant() }
        'residual' {
            # No program and no package: DisplayName is the only stable
            # identifier (the Name is typically a GUID recreated with the
            # rule). Fall back to Name when there is no DisplayName.
            $display = ([string]$Rule['displayName']).Trim()
            if ($display) { $display.ToLowerInvariant() }
            else { ([string]$Rule['name']).ToLowerInvariant() }
        }
        default { ([string]$Rule['name']).ToLowerInvariant() }
    }
    # RemoteAddress enters identity as a range category: keywords keep
    # their name, every concrete address collapses to 'specific'. The
    # concrete values stay on the record as an attribute.
    $keywords = @{ any = 'Any'; localsubnet = 'LocalSubnet'; dns = 'DNS'
        dhcp = 'DHCP'; wins = 'WINS'; defaultgateway = 'DefaultGateway'
        playtodevice = 'PlayToDevice' }
    $remoteKind = (@(([string]$Rule['remoteAddress']) -split ',' |
        ForEach-Object { $token = $_.Trim().ToLowerInvariant()
            if ($keywords.ContainsKey($token)) { $keywords[$token] }
            else { 'specific' } }) | Select-Object -Unique) -join ','
    $parts = @(
        $Rule['class']
        $Rule['direction']
        $Rule['action']
        $Rule['protocol']
        $Rule['localPort']
        $remoteKind
        (@($Rule['profile']) -join ',')
        $Rule['ownerKind']
        $target
    )
    $parts -join '|'
}
function Get-NRExternalRuleKey {
    # Identity of a rule from a store PSNetRules does not manage
    # (GroupPolicy, MDM, Dynamic, ...). The Name is not usable: Dynamic
    # (ICS) rules carry GUID names that change as the rules are
    # recreated, so change detection by Name would report the same rule
    # as new forever. Source + Group + DisplayName + Direction is
    # stable across recreation and is the unit report compares.
    # Group is part of the unit: the same DisplayName under a different
    # Group is a different rule arriving, not the known one recreated.
    [CmdletBinding()] [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Rule)
    "$($Rule['source'])|$($Rule['group'])|$($Rule['displayName'])|$($Rule['direction'])"
}
function Get-NRGroupByKey {
    # Group records by a derived key, preserving every instance.
    [CmdletBinding()] [OutputType([hashtable])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [scriptblock] $KeyOf)
    $groups = @{}
    foreach ($rule in @($Rules)) {
        $key = & $KeyOf $rule
        if (-not $groups.ContainsKey($key)) {
            $groups[$key] = [System.Collections.Generic.List[object]]::new()
        }
        $groups[$key].Add($rule)
    }
    $groups
}
Export-ModuleMember -Function ConvertTo-NRProgramTemplate, Get-NROwnerKind,
    Get-NRTemplateKey, Get-NRExternalRuleKey, Get-NRGroupByKey