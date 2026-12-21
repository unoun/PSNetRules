# Backup export and retention (spec section 12). No restore function:
# the JSON keeps full rule information for manual recovery. Retention
# only ever touches files matching the PSNetRules naming pattern, so a
# renamed backup is exempt by design.
Set-StrictMode -Version Latest
foreach ($moduleName in 'Config', 'Predicate') {
    Import-Module (Join-Path $PSScriptRoot "PSNetRules.$moduleName.psm1") -DisableNameChecking
}
$script:NRBackupNamePattern = '^backup-\d{8}-\d{6}\.json$'
function Select-NRBackupRule {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Snapshot,
        [AllowEmptyCollection()] [array] $Name = @(),
        [AllowEmptyString()] [string] $TemplateKey = '',
        [AllowEmptyCollection()] [array] $GarbageName = @(),
        [hashtable] $Match = @{}
    )
    foreach ($rule in @($Snapshot['rules'])) {
        if ($rule.name -in $Name -or $rule.templateKey -eq $TemplateKey -or
            $rule.name -in $GarbageName -or
            ($Match.Count -gt 0 -and (Test-NRPredicate -Rule $rule -Match $Match))) {
            $rule
        }
    }
}
function Export-NRBackup {
    [CmdletBinding(SupportsShouldProcess)] param(
        [Parameter(Mandatory)] [string] $BackupDir,
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rule,
        [Parameter(Mandatory)] [DateTimeOffset] $Now
    )
    $fileName = 'backup-{0}.json' -f $Now.ToString('yyyyMMdd-HHmmss')
    $path = Join-Path $BackupDir $fileName
    if ($PSCmdlet.ShouldProcess($path, 'Write backup')) {
        if (-not (Test-Path -LiteralPath $BackupDir)) {
            $null = New-Item -ItemType Directory -Path $BackupDir -Force
        }
        $content = [ordered]@{
            schemaVersion = 1
            createdAt     = $Now.ToString('o')
            rules         = @($Rule)
        } | ConvertTo-Json -Depth 8
        Write-NRAtomicFile -Path $path -Content $content
    }
    $path
}
function Get-NRBackupRetention {
    # minKeep wins over both age and count limits. Files not matching
    # the naming pattern are never candidates.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $File,
        [Parameter(Mandatory)] [DateTimeOffset] $Now,
        [int] $RetentionDays = 90,
        [int] $MaxCount = 0,
        [ValidateRange(0, 100000)] [int] $MinKeep = 10
    )
    $candidates = @($File | Where-Object { $_.Name -match $script:NRBackupNamePattern } |
            Sort-Object LastWriteTime -Descending)
    for ($index = 0; $index -lt $candidates.Count; $index++) {
        if ($index -lt $MinKeep) { continue }
        $ageDays = ($Now - [DateTimeOffset]$candidates[$index].LastWriteTime).TotalDays
        $tooOld = $RetentionDays -gt 0 -and $ageDays -gt $RetentionDays
        $tooMany = $MaxCount -gt 0 -and $index -ge $MaxCount
        if ($tooOld -or $tooMany) { $candidates[$index] }
    }
}
function Invoke-NRBackupRetention {
    [CmdletBinding(SupportsShouldProcess)] param(
        [Parameter(Mandatory)] [string] $BackupDir,
        [Parameter(Mandatory)] [DateTimeOffset] $Now,
        [int] $RetentionDays = 90,
        [int] $MaxCount = 0,
        [ValidateRange(0, 100000)] [int] $MinKeep = 10
    )
    if (-not (Test-Path -LiteralPath $BackupDir)) { return }
    $files = @(Get-ChildItem -LiteralPath $BackupDir -File)
    $remove = @(Get-NRBackupRetention -File $files -Now $Now `
            -RetentionDays $RetentionDays -MaxCount $MaxCount -MinKeep $MinKeep)
    foreach ($file in $remove) {
        if ($PSCmdlet.ShouldProcess($file.FullName, 'Remove expired backup')) {
            Remove-Item -LiteralPath $file.FullName -Force
        }
        $file.Name
    }
}
Export-ModuleMember -Function Select-NRBackupRule, Export-NRBackup,
Get-NRBackupRetention, Invoke-NRBackupRetention
