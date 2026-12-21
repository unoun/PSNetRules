$results = @(
    Invoke-ScriptAnalyzer `
        -Path $PSScriptRoot `
        -CustomRulePath (Join-Path $PSScriptRoot 'PSScriptAnalyzerRules.psm1') `
        -IncludeDefaultRules `
        -Settings (Join-Path $PSScriptRoot 'PSScriptAnalyzerSettings.psd1')
)
if ($results.Count -eq 0) {
    Write-Information 'PSScriptAnalyzer: No issues found.' -InformationAction Continue
} else {
    $results
    throw "PSScriptAnalyzer reported $($results.Count) finding(s)."
}
