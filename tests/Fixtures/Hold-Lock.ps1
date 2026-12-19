param([string] $LockPath, [string] $ReadyPath)
Import-Module $PSScriptRoot/../../src/Redesign/PSNetRules.Config.psm1 -Force
$lock = Enter-NRConfigLock -Path $LockPath
Set-Content -LiteralPath $ReadyPath -Value 'ready'
foreach ($attempt in 1..300) {
    if (Test-Path -LiteralPath "$ReadyPath.release") { break }
    Start-Sleep -Milliseconds 100
}
$lock.Dispose()
