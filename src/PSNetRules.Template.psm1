# Template keys: rule identity independent of Name (spec section 4).
# Only pure-version segments and WindowsApps package names are normalized.
Set-StrictMode -Version Latest
$script:NRVersionSegmentPattern = '^\d+(\.\d+){2,}$'
$script:NRWindowsAppsPattern = '^(?<prefix>.*\\WindowsApps\\)[^\\]+_(?:\d+(?:\.\d+){2,})_[^\\]+(?<rest>\\.*)$'
$script:NRRemoteKeyword = @{ any = 'Any'; localsubnet = 'LocalSubnet'
    dns = 'DNS'; dhcp = 'DHCP'; wins = 'WINS'
    defaultgateway = 'DefaultGateway'; playtodevice = 'PlayToDevice'
}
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
    # Target field from identity data, never the class name.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule)
    $identity = if ($Rule['identity']) { $Rule['identity'] } else { @{ target = 'name' } }
    $value = ([string]$Rule[$identity['target']]).Trim()
    if (-not $value -and $identity['fallback']) { $value = ([string]$Rule[$identity['fallback']]).Trim() }
    $target = if ($identity['target'] -eq 'program') {
        ConvertTo-NRProgramTemplate -Program $value
    } else { $value.ToLowerInvariant() }
    # RemoteAddress enters identity as a range category: keywords keep
    # their name, concrete addresses collapse to 'specific'.
    $remoteKind = (@(([string]$Rule['remoteAddress']) -split ',' |
                ForEach-Object { $token = $_.Trim().ToLowerInvariant()
                    if ($script:NRRemoteKeyword.ContainsKey($token)) {
                        $script:NRRemoteKeyword[$token]
                    } else { 'specific' } }) | Select-Object -Unique) -join ','
    @($Rule['class'], $Rule['direction'], $Rule['action'],
        $Rule['protocol'], $Rule['localPort'], $remoteKind,
        (@($Rule['profile']) -join ','), $Rule['ownerKind'], $target) -join '|'
}
function Get-NRExternalRuleKey {
    # Identity of an unmanaged-store rule: Name churns on recreation
    # (Dynamic/ICS GUID names), so report compares source + Group +
    # DisplayName + Direction; Group distinguishes same-named rules.
    [CmdletBinding()] [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Rule)
    "$($Rule['source'])|$($Rule['group'])|$($Rule['displayName'])|$($Rule['direction'])"
}
Export-ModuleMember -Function ConvertTo-NRProgramTemplate, Get-NROwnerKind,
Get-NRTemplateKey, Get-NRExternalRuleKey
