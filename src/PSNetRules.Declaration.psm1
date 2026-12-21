# Declared-set management (profiles, NRPT, dynamic keywords), the
# declaration file format, and the declare merge (spec sections 5, 6, 14).
# OS changes are presented as command strings, never executed.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'PSNetRules.Config.psm1') -DisableNameChecking
$script:NRProfileField = [ordered]@{
    enabled = @('Enabled', 'bool'); defaultInboundAction = @('DefaultInboundAction', 'string'); defaultOutboundAction = @('DefaultOutboundAction', 'string'); allowInboundRules = @('AllowInboundRules', 'string'); allowLocalFirewallRules = @('AllowLocalFirewallRules', 'string'); allowLocalIPsecRules = @('AllowLocalIPsecRules', 'string')
    allowUserApps = @('AllowUserApps', 'string'); allowUserPorts = @('AllowUserPorts', 'string'); allowUnicastResponseToMulticast = @('AllowUnicastResponseToMulticast', 'string'); notifyOnListen = @('NotifyOnListen', 'string'); enableStealthModeForIPsec = @('EnableStealthModeForIPsec', 'string'); logFileName = @('LogFileName', 'string')
    logMaxSizeKilobytes = @('LogMaxSizeKilobytes', 'number'); logAllowed = @('LogAllowed', 'string'); logBlocked = @('LogBlocked', 'string'); logIgnored = @('LogIgnored', 'string'); disabledInterfaceAliases = @('DisabledInterfaceAliases', 'array')
}
$script:NRNrptField = [ordered]@{
    namespace = @('Namespace', 'array'); ipsecTrustAuthority = @('IPsecCARestriction', 'string'); daNameServers = @('DirectAccessDnsServers', 'array'); daEnable = @('DirectAccessEnabled', 'bool'); daIPsecEncryptionType = @('DirectAccessQueryIPsecEncryption', 'string'); daIPsecRequired = @('DirectAccessQueryIPsecRequired', 'string')
    daProxyServerName = @('DirectAccessProxyName', 'string'); daProxyType = @('DirectAccessProxyType', 'string'); nameServers = @('NameServers', 'array'); nameEncoding = @('NameEncoding', 'string'); dnsSecEnable = @('DnsSecEnabled', 'bool'); dnsSecIPsecEncryptionType = @('DnsSecQueryIPsecEncryption', 'string')
    dnsSecIPsecRequired = @('DnsSecQueryIPsecRequired', 'string'); dnsSecValidationRequired = @('DnsSecValidationRequired', 'string'); displayName = @('DisplayName', 'string'); comment = @('Comment', 'string')
}
$script:NRDynamicField = [ordered]@{
    keyword = @('Keyword', 'string'); addresses = @('Addresses', 'array'); autoResolve = @('AutoResolve', 'bool')
}
# One metadata table per kind: file section, object property, identity
# field, and either a field table or the allowed fields.
$script:NRDeclarationKind = [ordered]@{
    deviation      = @{ section = 'deviations'; property = 'Deviations'
        identity = 'name'; allowed = @('kind', 'policy', 'name', 'enabled')
    }
    accepted       = @{ section = 'accepted'; property = 'Accepted'
        identity = 'templateKey'; allowed = @('kind', 'templateKey')
    }
    profile        = @{ section = 'profiles'; property = 'Profiles'
        identity = 'name'; fields = $script:NRProfileField; prefix = @('kind', 'name')
        entryId = 'name'; sourceId = 'Name'
    }
    nrpt           = @{ section = 'nrpt'; property = 'Nrpt'
        fields = $script:NRNrptField; prefix = @('kind'); entryId = 'id'; sourceId = 'Name'
    }
    dynamicKeyword = @{ section = 'dynamicKeywords'
        property = 'DynamicKeywords'; identity = 'keyword'
        fields = $script:NRDynamicField; prefix = @('kind'); entryId = 'id'; sourceId = 'Id'
    }
}
function Get-NRAllowedField {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Kind)
    $spec = $script:NRDeclarationKind[$Kind]
    if ($spec['allowed']) { $spec['allowed'] }
    else { @($spec['prefix']) + @($spec['fields'].Keys) }
}
function ConvertTo-NRFieldValue {
    [CmdletBinding()] param([AllowNull()] [object] $Value, [Parameter(Mandatory)] [string] $Kind)
    switch ($Kind) {
        'bool' { [bool]($Value -eq $true -or [string]$Value -eq 'True') }
        'number' { if ($null -eq $Value) { 0 } else { [long]$Value } }
        'array' {
            if ($null -eq $Value) { , @() }
            else { , @($Value | ForEach-Object { [string]$_ }) }
        }
        default { if ($null -eq $Value) { '' } else { [string]$Value } }
    }
}
function ConvertTo-NRDeclaredSetEntry {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Kind, [Parameter(Mandatory)] [object] $Source)
    $spec = $script:NRDeclarationKind[$Kind]
    $entry = [ordered]@{ $spec['entryId'] = [string]$Source.($spec['sourceId']) }
    $table = $script:NRDeclarationKind[$Kind]['fields']
    foreach ($field in $table.Keys) {
        $property = $Source.PSObject.Properties[$table[$field][0]]
        $value = if ($property) { $property.Value }
        $entry[$field] = ConvertTo-NRFieldValue -Value $value -Kind $table[$field][1]
    }
    $entry
}
function Get-NRDeclarationIdentity {
    [CmdletBinding()] [OutputType([string])] param([Parameter(Mandatory)] [string] $Kind, [Parameter(Mandatory)] [object] $Entry)
    $field = $script:NRDeclarationKind[$Kind]['identity']
    if ($Kind -eq 'nrpt') {
        if (-not $Entry.Contains('namespace')) { ''; return }
        (@($Entry.namespace) | ForEach-Object {
            $_.Trim().ToLowerInvariant() } | Sort-Object) -join ','
        return
    }
    if (-not $Entry.Contains($field)) { ''; return }
    ([string]$Entry[$field]).ToLowerInvariant()
}
function ConvertTo-NRDeclarationEntry {
    # Declaration JSON is read as hashtables throughout.
    [CmdletBinding()] param([AllowNull()] [object] $InputObject)
    $kind = if ($InputObject -is [System.Collections.IDictionary]) {
        [string]$InputObject['kind']
    }
    if (-not $kind -or -not $script:NRDeclarationKind.Contains($kind)) {
        throw "Declaration needs a kind: $($script:NRDeclarationKind.Keys -join ', ')"
    }
    $entry = [ordered]@{ kind = $kind }
    $table = $script:NRDeclarationKind[$kind]['fields']
    foreach ($key in $InputObject.Keys) {
        if ($key -eq 'kind') { continue }
        $value = $InputObject[$key]
        $entry[$key] = if ($table -and $table.Contains($key)) {
            ConvertTo-NRFieldValue -Value $value -Kind $table[$key][1]
        } elseif ($key -eq 'enabled') {
            ConvertTo-NRFieldValue -Value $value -Kind 'bool'
        } else { [string]$value }
    }
    $entry
}
function ConvertTo-NRDeclarationSectionEntry {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Kind,
        [AllowNull()] [object] $Entry)
    if ($Entry -is [System.Collections.IDictionary]) { $Entry['kind'] = $Kind }
    ConvertTo-NRDeclarationEntry $Entry
}
function Get-NRDeclarationFileSection {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Parsed,
        [Parameter(Mandatory)] [string] $Kind)
    $spec = $script:NRDeclarationKind[$Kind]
    if ($Parsed.Contains($spec['section'])) {
        @($Parsed[$spec['section']] | ForEach-Object {
                ConvertTo-NRDeclarationSectionEntry $Kind $_ })
    }
}
function Read-NRDeclarationFile {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
    $result = [ordered]@{}
    foreach ($kind in $script:NRDeclarationKind.Keys) {
        $result[$script:NRDeclarationKind[$kind]['property']] = @()
    }
    if (Test-Path -LiteralPath $Path) {
        $parsed = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop |
            ConvertFrom-Json -AsHashtable
        if ($parsed -is [System.Collections.IDictionary]) {
            foreach ($kind in $script:NRDeclarationKind.Keys) {
                $property = $script:NRDeclarationKind[$kind]['property']
                $result[$property] = @(Get-NRDeclarationFileSection $parsed $kind)
            }
        }
    }
    [pscustomobject]$result
}
function Get-NRDeclarationSection {
    [CmdletBinding()] param([Parameter(Mandatory)] [object] $Declaration,
        [Parameter(Mandatory)] [string] $Kind)
    $property = $Declaration.PSObject.Properties[
    $script:NRDeclarationKind[$Kind]['property']]
    if (-not $property) { return }
    foreach ($entry in @($property.Value)) {
        ConvertTo-NRDeclarationSectionEntry $Kind $entry
    }
}
function Get-NRDeclarationEntryError {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Kind, [Parameter(Mandatory)] [object] $Entry, [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $PolicyId)
    $allowed = Get-NRAllowedField -Kind $Kind
    foreach ($field in $Entry.Keys) {
        if ($field -notin $allowed) { "unknown field '$field' in $Kind declaration" }
    }
    if ($Kind -eq 'profile' -and $Entry.name -notin 'Domain', 'Private', 'Public') { "profile declaration names unknown profile '$($Entry.name)'" }
    if ($Kind -eq 'deviation') {
        if ($Entry.Contains('policy') -and $Entry.policy -notin $PolicyId) { "declaration for '$($Entry.name)' names unknown policy '$($Entry.policy)'" }
        if (-not $Entry.Contains('enabled')) { "declaration for '$($Entry.name)' has no enabled value" }
    }
}
function Get-NRDeclarationError {
    [CmdletBinding()] param([Parameter(Mandatory)] [object] $Declaration, [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $PolicyId)
    foreach ($kind in $script:NRDeclarationKind.Keys) {
        $seen = @{}
        foreach ($entry in @(Get-NRDeclarationSection -Declaration $Declaration -Kind $kind)) {
            Get-NRDeclarationEntryError -Kind $kind -Entry $entry -PolicyId $PolicyId
            $identity = Get-NRDeclarationIdentity -Kind $kind -Entry $entry
            if (-not $identity) {
                "$kind declaration without identity (name/namespace/keyword/templateKey)"
                continue
            }
            if ($seen.ContainsKey($identity)) { "duplicate $kind declaration for '$identity'" }
            $seen[$identity] = $true
        }
    }
}
function Format-NRFieldValue {
    [CmdletBinding()] [OutputType([string])] param([AllowNull()] [object] $Value)
    if ($null -eq $Value) { '' }
    elseif ($Value -is [array]) { @($Value | Sort-Object) -join ',' }
    else { [string]$Value }
}
function Get-NRDeclarationDiff {
    [CmdletBinding()] param([Parameter(Mandatory)] [object] $Declared, [Parameter(Mandatory)] [object] $Actual)
    foreach ($field in $Declared.Keys) {
        if ($field -eq 'kind') { continue }
        $declaredValue = Format-NRFieldValue $Declared[$field]
        $actualValue = if ($Actual.Contains($field)) { Format-NRFieldValue $Actual[$field] }
        if ($declaredValue -ne $actualValue) { "$field`: declared=$declaredValue actual=$actualValue" }
    }
}
function Get-NRDeclarationSnippet {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Kind, [Parameter(Mandatory)] [object] $Entry)
    $snippet = [ordered]@{ kind = $Kind }
    if ($Kind -eq 'profile') { $snippet.name = $Entry.name }
    $table = $script:NRDeclarationKind[$Kind]['fields']
    foreach ($field in $table.Keys) { $snippet[$field] = $Entry[$field] }
    $snippet
}
function Format-NRCommandPart {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Parameter,
        [AllowNull()] [object] $Value)
    $rendered = if ($Value -is [array]) {
        '@(' + ((@($Value) | ForEach-Object { "'$_'" }) -join ', ') + ')'
    } elseif ($Value -is [bool]) { "`$$Value" } else { "'$Value'" }
    "-$Parameter $rendered"
}
function Get-NRRealizeCommand {
    [CmdletBinding()] [OutputType([string])] param(
        [Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [object] $Declared,
        [AllowNull()] [object] $Actual
    )
    $table = $script:NRDeclarationKind[$Kind]['fields']
    $parts = foreach ($field in $Declared.Keys) {
        if ($field -in 'kind', 'name' -or -not $table.Contains($field)) { continue }
        $value = $Declared[$field]
        if ($Actual -and
            (Format-NRFieldValue $value) -eq (Format-NRFieldValue $Actual[$field])) {
            continue
        }
        Format-NRCommandPart -Parameter $table[$field][0] -Value $value
    }
    $template = @{
        profile        = @('Set-NetFirewallProfile -Name {1} {0}',
            'Set-NetFirewallProfile -Name {1} {0}')
        nrpt           = @('Add-DnsClientNrptRule {0}',
            "Set-DnsClientNrptRule -Name '{1}' {0}")
        dynamicKeyword = @('New-NetFirewallDynamicKeywordAddress {0}',
            "Set-NetFirewallDynamicKeywordAddress -Id '{1}' {0}")
    }[$Kind][[int][bool]$Actual]
    $target = if ($Kind -eq 'profile') { $Declared.name }
    elseif ($Actual) { $Actual.id } else { '' }
    $template -f ($parts -join ' '), $target
}
function New-NRDeclaredSetItem {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [string] $Detail,
        [string] $Snippet = '', [string] $Command = '',
        [AllowNull()] [object] $Declaration = $null)
    [pscustomobject]@{ Kind = $Kind; Name = $Name; Detail = $Detail
        Snippet = $Snippet; Command = $Command; Declaration = $Declaration
    }
}
function Get-NRDeclaredSetItem {
    [CmdletBinding()] param( [Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Actual,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Declared
    )
    $declaredByIdentity = @{}
    foreach ($entry in $Declared) {
        $declaredByIdentity[(Get-NRDeclarationIdentity -Kind $kind -Entry $entry)] = $entry
    }
    $actualByIdentity = @{}
    foreach ($entry in $Actual) {
        $identity = Get-NRDeclarationIdentity -Kind $kind -Entry $entry
        if ($actualByIdentity.ContainsKey($identity)) {
            New-NRDeclaredSetItem -Kind "duplicate-$kind" -Name $identity `
                -Detail "Multiple $kind entries share identity '$identity'"
        }
        $actualByIdentity[$identity] = $entry
    }
    foreach ($identity in $actualByIdentity.Keys) {
        $entry = $actualByIdentity[$identity]
        $declaration = $declaredByIdentity[$identity]
        if (-not $declaration) {
            if ($kind -eq 'dynamicKeyword') { continue }
            $snippet = Get-NRDeclarationSnippet -Kind $kind -Entry $entry
            New-NRDeclaredSetItem -Kind "undeclared-$kind" -Name $identity `
                -Detail "Undeclared $kind '$identity'" `
                -Snippet ($snippet | ConvertTo-Json -Compress -Depth 4) `
                -Declaration ([pscustomobject]$snippet)
            continue
        }
        $diff = @(Get-NRDeclarationDiff -Declared $declaration -Actual $entry)
        if ($diff.Count -gt 0) {
            New-NRDeclaredSetItem -Kind "$kind-mismatch" -Name $identity `
                -Detail "$kind '$identity' differs: $($diff -join '; ')" `
                -Command (Get-NRRealizeCommand -Kind $kind -Declared $declaration -Actual $entry)
        }
    }
    foreach ($identity in $declaredByIdentity.Keys) {
        if (-not $actualByIdentity.ContainsKey($identity)) {
            New-NRDeclaredSetItem -Kind "declared-$kind-missing" -Name $identity `
                -Detail "Declared $kind '$identity' does not exist" `
                -Command (Get-NRRealizeCommand -Kind $kind -Declared $declaredByIdentity[$identity] -Actual $null)
        }
    }
}
function Merge-NRDeclarationEntry {
    [CmdletBinding()] param([Parameter(Mandatory)] [object] $Entry, [Parameter(Mandatory)] [object] $List)
    $kind = $Entry.kind
    $identity = Get-NRDeclarationIdentity -Kind $kind -Entry $Entry
    if (-not $identity) { throw "$kind declaration without identity" }
    $existing = @($List | Where-Object {
            (Get-NRDeclarationIdentity -Kind $kind -Entry $_) -eq $identity }) | Select-Object -First 1
    if (-not $existing) { $List.Add($Entry); "Added $kind declaration '$identity'"; return }
    $diff = @(Get-NRDeclarationDiff -Declared $Entry -Actual $existing) +
    @(Get-NRDeclarationDiff -Declared $existing -Actual $Entry)
    if ($diff.Count -eq 0) { "Unchanged $kind declaration '$identity'"; return }
    $List[$List.IndexOf($existing)] = $Entry
    "Replaced $kind declaration '$identity': $($diff -join '; ')"
}
function Invoke-NRDeclare {
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $InputText, [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $PolicyId)
    if (-not $InputText.Trim()) { throw 'declare needs declaration JSON on stdin or -InputFile.' }
    $source = Get-NRDeclareSource -Parsed ($InputText |
            ConvertFrom-Json -AsHashtable -ErrorAction Stop)
    $incoming = @($source | ForEach-Object { ConvertTo-NRDeclarationEntry -InputObject $_ })
    $current = Read-NRDeclarationFile -Path $Path
    $sections = [ordered]@{}
    foreach ($kind in $script:NRDeclarationKind.Keys) {
        $sections[$script:NRDeclarationKind[$kind]['section']] =
        [System.Collections.Generic.List[object]]::new([object[]]@(
                Get-NRDeclarationSection -Declaration $current -Kind $kind))
    }
    $lines = foreach ($entry in $incoming) {
        Merge-NRDeclarationEntry -Entry $entry -List $sections[$script:NRDeclarationKind[$entry.kind]['section']]
    }
    $merged = [ordered]@{}; $output = [ordered]@{}
    foreach ($kind in $script:NRDeclarationKind.Keys) {
        $spec = $script:NRDeclarationKind[$kind]
        $entries = @($sections[$spec['section']])
        $merged[$spec['property']] = $entries
        $output[$spec['section']] = $entries
    }
    $errors = @(Get-NRDeclarationError `
            -Declaration ([pscustomobject]$merged) -PolicyId $PolicyId)
    if ($errors.Count -gt 0) { throw ($errors -join '; ') }
    if ($PSCmdlet.ShouldProcess($Path, 'Merge declarations')) {
        Write-NRAtomicFile -Path $Path -Content ($output | ConvertTo-Json -Depth 6)
    }
    $lines -join "`n"
}
function Get-NRDeclareSource {
    # Report form contributes each Attention item's Declaration.
    [CmdletBinding()] param([AllowNull()] [object] $Parsed)
    if ($Parsed -isnot [System.Collections.IDictionary] -or
        -not $Parsed.Contains('Attention')) {
        return , @($Parsed)
    }
    $source = @($Parsed['Attention'] | ForEach-Object {
            if ($_ -is [System.Collections.IDictionary] -and
                $_.Contains('Declaration')) { $_['Declaration'] }
        } | Where-Object { $null -ne $_ })
    if ($source.Count -eq 0) {
        throw 'declare input has no Declaration to import.'
    }
    , $source
}
Export-ModuleMember -Function ConvertTo-NRDeclaredSetEntry, Get-NRDeclarationIdentity,
ConvertTo-NRDeclarationEntry, Read-NRDeclarationFile, Get-NRDeclarationSection, Get-NRDeclarationError,
Get-NRDeclarationDiff, Format-NRFieldValue, Get-NRDeclarationSnippet, Get-NRRealizeCommand, Get-NRDeclaredSetItem, Invoke-NRDeclare, Get-NRAllowedField
