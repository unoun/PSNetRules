# Dot-sourced from InModuleScope BeforeAll blocks. Test discovery loads
# the root module before coverage starts, so re-running the internal
# parts in the same module session makes their top-level commands
# visible to the coverage gate without unloading the module.
foreach ($partName in 'Config', 'Predicate', 'Template', 'Policy', 'Records',
    'Provider', 'Capture', 'Declaration', 'Report', 'Garbage', 'Query',
    'Backup', 'Cli') {
    . (Join-Path $PSScriptRoot "../../src/PSNetRules.$partName.ps1")
}
