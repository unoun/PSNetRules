# Configuration directory resolution for the redesign (spec section 9).
# Resolution order: explicit -ConfigDir, then XDG_CONFIG_HOME, then the
# Windows default %APPDATA%. Everything (declarations, policies, records,
# snapshot) lives under the resolved directory with fixed file names.
Set-StrictMode -Version Latest

$script:NRConfigFileNames = [ordered]@{
    Policies     = 'policies.json'
    Declarations = 'declarations.json'
    Records      = 'records.jsonl'
    Snapshot     = 'snapshot.json'
    BackupDir    = 'backups'
}

<#
.SYNOPSIS
    Resolves the configuration directory.
#>
function Resolve-NRConfigDir {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $ConfigDir,
        [hashtable] $Environment = @{
            XDG_CONFIG_HOME = $env:XDG_CONFIG_HOME
            APPDATA         = $env:APPDATA
        }
    )
    if ($ConfigDir) {
        [System.IO.Path]::GetFullPath($ConfigDir)
        return
    }
    foreach ($variable in 'XDG_CONFIG_HOME', 'APPDATA') {
        $base = $Environment[$variable]
        # Relative base paths are ignored: XDG requires absolute paths, and a
        # relative APPDATA would silently depend on the working directory.
        if ($base -and [System.IO.Path]::IsPathFullyQualified($base)) {
            Join-Path $base 'PSNetRules'
            return
        }
    }
    throw 'Cannot resolve the configuration directory: pass -ConfigDir or set XDG_CONFIG_HOME or APPDATA to an absolute path.'
}

<#
.SYNOPSIS
    Returns the fixed file layout under the configuration directory.
#>
function Get-NRConfigPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ConfigDir
    )
    $paths = [ordered]@{ ConfigDir = $ConfigDir }
    foreach ($name in $script:NRConfigFileNames.Keys) {
        $paths[$name] = Join-Path $ConfigDir $script:NRConfigFileNames[$name]
    }
    [pscustomobject]$paths
}

Export-ModuleMember -Function Resolve-NRConfigDir, Get-NRConfigPath
