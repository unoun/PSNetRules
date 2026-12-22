# Loader for the PSNetRules modules.
Set-StrictMode -Version Latest
foreach ($moduleName in 'Config', 'Predicate', 'Template', 'Policy', 'Records', 'Provider', 'Capture', 'Declaration', 'Report', 'Garbage', 'Query', 'Backup', 'Cli') {
    Import-Module (Join-Path $PSScriptRoot "PSNetRules.$moduleName.psm1") -DisableNameChecking -Force -Global
}
