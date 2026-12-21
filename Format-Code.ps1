<#
.SYNOPSIS
    Formats every tracked PowerShell file with PSScriptAnalyzer
    Invoke-Formatter.

.DESCRIPTION
    Applies FormatterSettings.psd1 to every *.ps1, *.psm1, and *.psd1
    file tracked by git, including the root helper scripts and
    contract-tests/, so no script in the repository drifts outside
    the formatter and syntax check. Untracked files are not targets:
    a leftover or personal script in the working tree must not fail
    verification, and a new file becomes a target once it is added
    to git. Outside a git working tree, every such file under this
    directory is a target instead. The canonical form is the
    formatter output with trailing whitespace stripped
    (Invoke-Formatter leaves trailing spaces where it moves a
    closing brace to its own line), LF line endings, and exactly
    one final newline. With -Check, nothing is written; unformatted
    files are listed and the exit code is 1.
#>
[CmdletBinding()]
param([switch] $Check)

$ErrorActionPreference = 'Stop'
Import-Module PSScriptAnalyzer -ErrorAction Stop
$settings = Import-PowerShellDataFile -LiteralPath (
    Join-Path $PSScriptRoot 'FormatterSettings.psd1')

function Get-FormatterTargetFile {
    [CmdletBinding()]
    param()
    if (Get-Command git -ErrorAction Ignore) {
        $listed = @(git -C $PSScriptRoot ls-files -- '*.ps1' '*.psm1' '*.psd1' 2>$null)
        if ($LASTEXITCODE -eq 0) {
            $listed |
                ForEach-Object { Join-Path $PSScriptRoot $_ } |
                Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
                ForEach-Object { Get-Item -LiteralPath $_ }
            return
        }
    }
    Get-ChildItem -Path $PSScriptRoot -Recurse -File -Include '*.ps1',
    '*.psm1', '*.psd1' |
        Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' }
}

function ConvertTo-CanonicalForm {
    [CmdletBinding()] [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)
    $lines = $Text -split "`r?`n" | ForEach-Object { $_ -replace '[ \t]+$', '' }
    ($lines -join "`n").TrimEnd("`n") + "`n"
}

$files = @(Get-FormatterTargetFile) | Sort-Object FullName
$unformatted = [System.Collections.Generic.List[string]]::new()
foreach ($file in $files) {
    $text = Get-Content -LiteralPath $file.FullName -Raw
    $formatted = ConvertTo-CanonicalForm -Text (
        Invoke-Formatter -ScriptDefinition $text -Settings $settings)
    if ($text -cne $formatted) {
        $relative = $file.FullName.Substring($PSScriptRoot.Length + 1)
        if ($Check) {
            $unformatted.Add($relative)
        } else {
            [System.IO.File]::WriteAllText($file.FullName, $formatted,
                [System.Text.UTF8Encoding]::new($false))
            Write-Information "Formatted $relative" -InformationAction Continue
        }
    }
}
if ($Check -and $unformatted.Count -gt 0) {
    foreach ($path in $unformatted) {
        Write-Information "Not formatted: $path" -InformationAction Continue
    }
    Write-Information 'Run Format-Code.ps1 to format.' -InformationAction Continue
    exit 1
}
Write-Information "Formatter: $($files.Count) files checked." -InformationAction Continue
