# Template keys: rule identity independent of Name (spec section 4).
# Only pure-version path segments and the WindowsApps package full name are
# normalized to '*'; digit-mixed segments such as Office16 are left alone.
Set-StrictMode -Version Latest

$script:NRVersionSegmentPattern = '^\d+(\.\d+){2,}$'
$script:NRWindowsAppsPattern = '^(?<prefix>.*\\WindowsApps\\)[^\\]+_(?:\d+(?:\.\d+){2,})_[^\\]+(?<rest>\\.*)$'

<#
.SYNOPSIS
    Normalizes a program path into its template form.
#>
function ConvertTo-NRProgramTemplate {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Program)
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

<#
.SYNOPSIS
    Maps a rule owner to its identity category.
#>
function Get-NROwnerKind {
    # Owner enters identity as a category, never as a raw SID.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Owner)
    if (-not $Owner) { 'none'; return }
    if ($Owner -eq 'S-1-5-18') { 'system'; return }
    'user'
}

<#
.SYNOPSIS
    Builds the template key that identifies a rule.
#>
function Get-NRTemplateKey {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Rule)
    $target = switch ($Rule['class']) {
        'guid-program' { ConvertTo-NRProgramTemplate -Program $Rule['program'] }
        'capability' { ([string]$Rule['packageFamily']).ToLowerInvariant() }
        'guid-package' { ([string]$Rule['packageFamily']).ToLowerInvariant() }
        default { ([string]$Rule['name']).ToLowerInvariant() }
    }
    $parts = @(
        $Rule['class']
        $Rule['direction']
        $Rule['action']
        $Rule['protocol']
        $Rule['localPort']
        $Rule['remoteAddress']
        (@($Rule['profile']) -join ',')
        $target
    )
    $parts -join '|'
}

Export-ModuleMember -Function ConvertTo-NRProgramTemplate, Get-NROwnerKind, Get-NRTemplateKey
