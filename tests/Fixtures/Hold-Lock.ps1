param([string] $LockPath, [string] $ReadyPath)
$module = Import-Module $PSScriptRoot/../../src/PSNetRules.psm1 -Force -PassThru
$lock = & $module { param($Path) Enter-NRConfigLock -Path $Path } $LockPath
Set-Content -LiteralPath $ReadyPath -Value 'ready'
foreach ($attempt in 1..300) {
    if (Test-Path -LiteralPath "$ReadyPath.release") { break }
    Start-Sleep -Milliseconds 100
}
$lock.Dispose()
