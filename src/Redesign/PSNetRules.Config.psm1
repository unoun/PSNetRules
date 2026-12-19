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
    Lock         = '.lock'
}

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

function Enter-NRConfigLock {
    # Exclusive lock by keeping the lock file open with no sharing
    # (spec section 9). Holder info goes to a sidecar file because the
    # lock file itself cannot be read while held. The caller must
    # Dispose the returned stream. Read-only commands never lock.
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force
    try {
        $stream = [System.IO.FileStream]::new($Path,
            [System.IO.FileMode]::Create, [System.IO.FileAccess]::ReadWrite,
            [System.IO.FileShare]::None)
    }
    catch {
        $holder = '(holder unknown)'
        if (Test-Path -LiteralPath "$Path.info") {
            $holder = Get-Content -LiteralPath "$Path.info" -Raw
        }
        throw "Configuration is locked by another PSNetRules process: $holder"
    }
    $info = "pid=$PID host=$([Environment]::MachineName) " +
        "since=$([DateTimeOffset]::Now.ToString('o'))"
    [System.IO.File]::WriteAllText("$Path.info", $info)
    $stream
}

function Write-NRAtomicFile {
    # Temp file in the same directory plus rename, so readers never see
    # a partial file and a crash cannot truncate the previous content.
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Content
    )
    if ($PSCmdlet.ShouldProcess($Path, 'Write file atomically')) {
        $directory = Split-Path -Parent $Path
        $null = New-Item -ItemType Directory -Path $directory -Force
        $temp = Join-Path $directory ('.tmp-' + [guid]::NewGuid().ToString('N'))
        try {
            [System.IO.File]::WriteAllText($temp, $Content,
                [System.Text.UTF8Encoding]::new($false))
            [System.IO.File]::Move($temp, $Path, $true)
        }
        finally {
            if (Test-Path -LiteralPath $temp) {
                Remove-Item -LiteralPath $temp -Force
            }
        }
    }
}

Export-ModuleMember -Function Resolve-NRConfigDir, Get-NRConfigPath,
    Enter-NRConfigLock, Write-NRAtomicFile
