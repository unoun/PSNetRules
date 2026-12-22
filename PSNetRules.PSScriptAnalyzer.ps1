#requires -Version 7
Import-Module PSScriptAnalyzer -ErrorAction Stop
$results = @(
    foreach ($path in $PSScriptRoot, (Join-Path $PSScriptRoot 'contract-tests')) {
        Invoke-ScriptAnalyzer `
            -Path $path `
            -CustomRulePath (Join-Path $PSScriptRoot 'PSScriptAnalyzerRules.psm1') `
            -IncludeDefaultRules `
            -Settings (Join-Path $PSScriptRoot 'PSScriptAnalyzerSettings.psd1')
    }
)
if ($results.Count -eq 0) {
    Write-Information 'PSScriptAnalyzer: No issues found.' -InformationAction Continue
} else {
    $results | Format-List ScriptPath, Line, RuleName, Severity, Message
    throw "PSScriptAnalyzer reported $($results.Count) finding(s)."
}
