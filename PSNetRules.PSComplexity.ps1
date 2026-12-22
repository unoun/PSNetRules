#Requires -Version 7
Import-Module PSComplexity -ErrorAction Stop
$srcPath = Join-Path $PSScriptRoot 'src'

Measure-PSComplexity -Path $srcPath -Recurse | Sort-Object Cognitive -Descending |
    Format-Table File, Unit, Line, Cyclomatic, Cognitive

if (-not (Test-PSComplexity -Path $srcPath -Recurse -MaxCyclomatic 15 -MaxCognitive 15)) {
    throw 'Complexity gate failed'
}
