# Configuration directory resolution (spec section 9).
# Resolution order: explicit -ConfigDir, then XDG_CONFIG_HOME, then APPDATA.
Set-StrictMode -Version Latest
$script:NRConfigFileNames = [ordered]@{ Settings = 'settings.json'
    Policies = 'policies.json'; Declarations = 'declarations.json'
    Records = 'records.jsonl'; Snapshot = 'snapshot.json'
    BackupDir = 'backups'; Lock = '.lock'
}
function Resolve-NRConfigDir {
    [CmdletBinding()] [OutputType([string])]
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
    [CmdletBinding()] param(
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
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force
    try {
        $stream = [System.IO.FileStream]::new($Path,
            [System.IO.FileMode]::Create, [System.IO.FileAccess]::ReadWrite,
            [System.IO.FileShare]::None)
    } catch {
        $holder = Get-Content -LiteralPath "$Path.info" -Raw -ErrorAction Ignore
        if (-not $holder) { $holder = '(holder unknown)' }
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
    [CmdletBinding(SupportsShouldProcess)] param(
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
        } finally { Remove-Item -LiteralPath $temp -Force -ErrorAction Ignore }
    }
}
function Read-NRJsonFile {
    # JSON as hashtables; -Optional returns $null for a missing file.
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path, [switch] $Optional)
    if ($Optional -and -not (Test-Path -LiteralPath $Path)) { return $null }
    Get-Content -LiteralPath $Path -Raw -ErrorAction Stop |
        ConvertFrom-Json -AsHashtable
}
# Setting name -> default; the settings property is the capitalized name.
$script:NRSetting = [ordered]@{ recordsCompactionThresholdBytes = 8388608
    backupRetentionDays = 90; backupMaxCount = 0; backupMinKeep = 10
    fullCheckIntervalDays                                       = 30
}
function Read-NRSettingsFile {
    # Optional settings.json. Every setting is a non-negative integer;
    # 0 disables the compaction threshold, backup age, and backup count
    # limits. Unknown keys and invalid values are validation errors.
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
    $settings = [ordered]@{ Errors = @() }
    foreach ($key in $script:NRSetting.Keys) {
        $property = $key.Substring(0, 1).ToUpperInvariant() + $key.Substring(1)
        $settings[$property] = [long]$script:NRSetting[$key]
    }
    if (Test-Path -LiteralPath $Path) {
        $parsed = Read-NRJsonFile -Path $Path
        $errors = [System.Collections.Generic.List[string]]::new()
        foreach ($name in $parsed.Keys) {
            if (-not $script:NRSetting.Contains($name)) {
                $errors.Add("settings: unknown setting '$name'"); continue
            }
            $value = $parsed[$name]
            if (($value -isnot [long] -and $value -isnot [int]) -or $value -lt 0) {
                $errors.Add("settings: $name must be a non-negative integer")
                continue
            }
            $property = $name.Substring(0, 1).ToUpperInvariant() + $name.Substring(1)
            $settings[$property] = [long]$value
        }
        $settings.Errors = $errors.ToArray()
    }
    [pscustomobject]$settings
}
Export-ModuleMember -Function Resolve-NRConfigDir, Get-NRConfigPath,
Enter-NRConfigLock, Write-NRAtomicFile, Read-NRJsonFile, Read-NRSettingsFile
