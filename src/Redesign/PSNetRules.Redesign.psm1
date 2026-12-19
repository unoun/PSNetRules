# Loader for the redesign modules. The legacy src/PSNetRules.psm1 remains
# untouched while the new implementation grows beside it.
Set-StrictMode -Version Latest

foreach ($moduleName in 'Config', 'Predicate', 'Classify', 'Template', 'Policy', 'Records', 'Provider', 'Capture', 'Declaration', 'Report', 'Garbage', 'Query', 'Backup', 'Cli') {
    Import-Module (Join-Path $PSScriptRoot "PSNetRules.$moduleName.psm1") -DisableNameChecking
}
