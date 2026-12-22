# The only public module. Internal parts share this module session state;
# only the command entry point is exported.
Set-StrictMode -Version Latest
foreach ($partName in 'Config', 'Predicate', 'Template', 'Policy', 'Records',
    'Provider', 'Capture', 'Declaration', 'Report', 'Garbage', 'Query',
    'Backup', 'Cli') {
    . (Join-Path $PSScriptRoot "PSNetRules.$partName.ps1")
}
Export-ModuleMember -Function Invoke-NRCommand
