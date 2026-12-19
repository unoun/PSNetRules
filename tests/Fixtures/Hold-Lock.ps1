param([string] $LockPath, [string] $ReadyPath)
Import-Module $PSScriptRoot/../../src/Redesign/PSNetRules.Config.psm1 -Force
$lock = Enter-NRConfigLock -Path $LockPath
Set-Content -LiteralPath $ReadyPath -Value 'ready'
Start-Sleep -Seconds 8
$lock.Dispose()
