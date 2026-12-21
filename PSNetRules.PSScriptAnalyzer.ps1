$rootFiles = $null
if (Get-Command git -ErrorAction Ignore) {
    $listed = @(git -C $PSScriptRoot ls-files -- ':(glob)*.ps1' ':(glob)*.psm1' ':(glob)*.psd1' 2>$null)
    if ($LASTEXITCODE -eq 0) {
        $rootFiles = $listed
    }
}
if ($null -eq $rootFiles) {
    $rootFiles = @(Get-ChildItem -Path $PSScriptRoot -File -Include '*.ps1', '*.psm1', '*.psd1' |
            ForEach-Object { $_.Name })
}
$results = @(
    foreach ($rootFile in $rootFiles) {
        $path = Join-Path $PSScriptRoot $rootFile
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Invoke-ScriptAnalyzer `
                -Path $path `
                -CustomRulePath (Join-Path $PSScriptRoot 'PSScriptAnalyzerRules.psm1') `
                -IncludeDefaultRules `
                -Settings (Join-Path $PSScriptRoot 'PSScriptAnalyzerSettings.psd1')
        }
    }
)
if ($results.Count -eq 0) {
    Write-Information 'PSScriptAnalyzer: No issues found.' -InformationAction Continue
} else {
    $results
    throw "PSScriptAnalyzer reported $($results.Count) finding(s)."
}
