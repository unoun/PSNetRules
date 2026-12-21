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
$script:NRDeclarationSection = [ordered]@{ deviation = 'deviations'
    accepted = 'accepted'; profile = 'profiles'; nrpt = 'nrpt'
    dynamicKeyword                                   = 'dynamicKeywords'
}
function Get-NRFieldTable {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Kind)
    switch ($Kind) {
        'profile' { $script:NRProfileField }
        'nrpt' { $script:NRNrptField } 'dynamicKeyword' { $script:NRDynamicField }
    }
}
function Get-NRAllowedField {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Kind)
    switch ($Kind) {
        'deviation' { 'kind', 'policy', 'name', 'enabled' } 'accepted' { 'kind', 'templateKey' }
        'profile' { @('kind', 'name') + @($script:NRProfileField.Keys) }
        'nrpt' { @('kind') + @($script:NRNrptField.Keys) }
        'dynamicKeyword' { @('kind') + @($script:NRDynamicField.Keys) }
    }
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
    $entry = [ordered]@{}
    if ($Kind -eq 'profile') { $entry.name = [string]$Source.Name }
    elseif ($Kind -eq 'nrpt') { $entry.id = [string]$Source.Name }
    else { $entry.id = [string]$Source.Id }
    $table = Get-NRFieldTable -Kind $Kind
    foreach ($field in $table.Keys) {
        $property = $Source.PSObject.Properties[$table[$field][0]]
        $value = if ($property) { $property.Value }
        $entry[$field] = ConvertTo-NRFieldValue -Value $value -Kind $table[$field][1]
    }
    $entry
}
function Get-NRDeclarationIdentity {
    [CmdletBinding()] [OutputType([string])] param([Parameter(Mandatory)] [string] $Kind, [Parameter(Mandatory)] [object] $Entry)
    $field = switch ($Kind) {
        'profile' { 'name' } 'dynamicKeyword' { 'keyword' }
        'deviation' { 'name' } 'accepted' { 'templateKey' }
    }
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
    [CmdletBinding()] param([Parameter(Mandatory)] [object] $InputObject)
    $kindProperty = $InputObject.PSObject.Properties['kind']
    if (-not $kindProperty -or
        -not $script:NRDeclarationSection.Contains([string]$kindProperty.Value)) {
        throw "Declaration needs a kind: $($script:NRDeclarationSection.Keys -join ', ')"
    }
    $kind = [string]$kindProperty.Value
    $entry = [ordered]@{ kind = $kind }
    foreach ($property in $InputObject.PSObject.Properties) {
        if ($property.Name -eq 'kind') { continue }
        $table = Get-NRFieldTable -Kind $kind
        if ($table -and $table.Contains($property.Name)) { $entry[$property.Name] = ConvertTo-NRFieldValue -Value $property.Value -Kind $table[$property.Name][1] }
        elseif ($property.Name -eq 'enabled') { $entry.enabled = ConvertTo-NRFieldValue -Value $property.Value -Kind 'bool' }
        else { $entry[$property.Name] = [string]$property.Value }
    }
    $entry
}
function ConvertFrom-NRDeclarationSection {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Kind, [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Entry)
    foreach ($item in $Entry) {
        if (-not $item.PSObject.Properties['kind']) { $item | Add-Member -NotePropertyName kind -NotePropertyValue $Kind }
        ConvertTo-NRDeclarationEntry -InputObject $item
    }
}
function Read-NRDeclarationFile {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
    $result = [ordered]@{}
    foreach ($section in $script:NRDeclarationSection.Values) {
        $result[$section] = @()
    }
    if (Test-Path -LiteralPath $Path) {
        $parsed = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json
        foreach ($kind in $script:NRDeclarationSection.Keys) {
            $section = $script:NRDeclarationSection[$kind]
            if ($parsed.PSObject.Properties[$section]) { $result[$section] = @(ConvertFrom-NRDeclarationSection -Kind $kind -Entry @($parsed.$section)) }
        }
    }
    [pscustomobject]@{
        Deviations = $result.deviations; Accepted = $result.accepted
        Profiles = $result.profiles; Nrpt = $result.nrpt
        DynamicKeywords = $result.dynamicKeywords
    }
}
function Get-NRDeclarationSection {
    [CmdletBinding()] param([Parameter(Mandatory)] [object] $Declaration, [Parameter(Mandatory)] [string] $Kind)
    $name = switch ($Kind) {
        'deviation' { 'Deviations' } 'accepted' { 'Accepted' }
        'profile' { 'Profiles' } 'nrpt' { 'Nrpt' }
        'dynamicKeyword' { 'DynamicKeywords' }
    }
    $property = $Declaration.PSObject.Properties[$name]
    if (-not $property) { return }
    foreach ($entry in @($property.Value)) {
        if ($entry -is [System.Collections.IDictionary]) { $entry; continue }
        if (-not $entry.PSObject.Properties['kind']) { $entry | Add-Member -NotePropertyName kind -NotePropertyValue $Kind }
        ConvertTo-NRDeclarationEntry -InputObject $entry
    }
}
function Get-NRDeclarationEntryError {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Kind, [Parameter(Mandatory)] [object] $Entry, [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $PolicyId)
    foreach ($field in $Entry.Keys) {
        if ($field -notin (Get-NRAllowedField -Kind $Kind)) { "unknown field '$field' in $Kind declaration" }
    }
    if ($Kind -eq 'profile' -and $Entry.name -notin 'Domain', 'Private', 'Public') { "profile declaration names unknown profile '$($Entry.name)'" }
    if ($Kind -eq 'deviation') {
        if ($Entry.Contains('policy') -and $Entry.policy -notin $PolicyId) { "declaration for '$($Entry.name)' names unknown policy '$($Entry.policy)'" }
        if (-not $Entry.Contains('enabled')) { "declaration for '$($Entry.name)' has no enabled value" }
    }
}
function Get-NRDeclarationError {
    [CmdletBinding()] param([Parameter(Mandatory)] [object] $Declaration, [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $PolicyId)
    foreach ($kind in $script:NRDeclarationSection.Keys) {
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
    $table = Get-NRFieldTable -Kind $Kind
    foreach ($field in $table.Keys) { $snippet[$field] = $Entry[$field] }
    $snippet
}
function Format-NRCommandPart {
    [CmdletBinding()] param([Parameter(Mandatory)] [string] $Kind, [Parameter(Mandatory)] [string] $Field, [AllowNull()] [object] $Value)
    $parameter = (Get-NRFieldTable -Kind $Kind)[$Field][0]
    $rendered = if ($Value -is [array]) {
        '@(' + ((@($Value) | ForEach-Object { "'$_'" }) -join ', ') + ')'
    } elseif ($Value -is [bool]) { "`$$Value" } else { "'$Value'" }
    "-$parameter $rendered"
}
function Get-NRRealizeCommand {
    [CmdletBinding()] [OutputType([string])] param(
        [Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [object] $Declared,
        [AllowNull()] [object] $Actual
    )
    $table = Get-NRFieldTable -Kind $Kind
    $parts = foreach ($field in $Declared.Keys) {
        if ($field -in 'kind', 'name' -or -not $table.Contains($field)) { continue }
        $value = $Declared[$field]
        if ($Actual -and
            (Format-NRFieldValue $value) -eq (Format-NRFieldValue $Actual[$field])) {
            continue
        }
        Format-NRCommandPart -Kind $Kind -Field $field -Value $value
    }
    switch ($Kind) {
        'profile' { "Set-NetFirewallProfile -Name $($Declared.name) $($parts -join ' ')" }
        'nrpt' {
            if ($Actual) { "Set-DnsClientNrptRule -Name '$($Actual.id)' $($parts -join ' ')" }
            else { "Add-DnsClientNrptRule $($parts -join ' ')" }
        }
        'dynamicKeyword' {
            if ($Actual) { "Set-NetFirewallDynamicKeywordAddress -Id '$($Actual.id)' $($parts -join ' ')" }
            else { "New-NetFirewallDynamicKeywordAddress $($parts -join ' ')" }
        }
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
            [pscustomobject]@{
                Kind = "duplicate-$kind"; Name = $identity
                Detail = "Multiple $kind entries share identity '$identity'"
                Snippet = ''; Command = ''; Declaration = $null
            }
        }
        $actualByIdentity[$identity] = $entry
    }
    foreach ($identity in $actualByIdentity.Keys) {
        $entry = $actualByIdentity[$identity]
        $declaration = $declaredByIdentity[$identity]
        if (-not $declaration) {
            if ($kind -eq 'dynamicKeyword') { continue }
            $snippet = Get-NRDeclarationSnippet -Kind $kind -Entry $entry
            [pscustomobject]@{
                Kind = "undeclared-$kind"; Name = $identity
                Detail  = "Undeclared $kind '$identity'"
                Snippet = $snippet | ConvertTo-Json -Compress -Depth 4
                Command = ''; Declaration = [pscustomobject]$snippet
            }
            continue
        }
        $diff = @(Get-NRDeclarationDiff -Declared $declaration -Actual $entry)
        if ($diff.Count -gt 0) {
            [pscustomobject]@{
                Kind = "$kind-mismatch"; Name = $identity
                Detail  = "$kind '$identity' differs: $($diff -join '; ')"
                Snippet = ''; Declaration = $null
                Command = Get-NRRealizeCommand -Kind $kind -Declared $declaration -Actual $entry
            }
        }
    }
    foreach ($identity in $declaredByIdentity.Keys) {
        if (-not $actualByIdentity.ContainsKey($identity)) {
            [pscustomobject]@{
                Kind = "declared-$kind-missing"; Name = $identity
                Detail  = "Declared $kind '$identity' does not exist"
                Snippet = ''; Declaration = $null
                Command = Get-NRRealizeCommand -Kind $kind -Declared $declaredByIdentity[$identity] -Actual $null
            }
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
    $source = Get-NRDeclareSource -Parsed ($InputText | ConvertFrom-Json -ErrorAction Stop)
    $incoming = @($source | ForEach-Object { ConvertTo-NRDeclarationEntry -InputObject $_ })
    $current = Read-NRDeclarationFile -Path $Path
    $sections = [ordered]@{}
    foreach ($kind in $script:NRDeclarationSection.Keys) {
        $sections[$script:NRDeclarationSection[$kind]] =
        [System.Collections.Generic.List[object]]::new([object[]]@(
                Get-NRDeclarationSection -Declaration $current -Kind $kind))
    }
    $lines = foreach ($entry in $incoming) {
        Merge-NRDeclarationEntry -Entry $entry -List $sections[$script:NRDeclarationSection[$entry.kind]]
    }
    $merged = [pscustomobject]@{ Deviations = @($sections.deviations); Accepted = @($sections.accepted)
        Profiles = @($sections.profiles); Nrpt = @($sections.nrpt)
        DynamicKeywords = @($sections.dynamicKeywords)
    }
    $errors = @(Get-NRDeclarationError -Declaration $merged -PolicyId $PolicyId)
    if ($errors.Count -gt 0) { throw ($errors -join '; ') }
    if ($PSCmdlet.ShouldProcess($Path, 'Merge declarations')) {
        $output = [ordered]@{}
        foreach ($section in $sections.Keys) { $output[$section] = @($sections[$section]) }
        Write-NRAtomicFile -Path $Path -Content ($output | ConvertTo-Json -Depth 6)
    }
    $lines -join "`n"
}
function Get-NRDeclareSource {
    # Report form contributes each Attention item's Declaration.
    [CmdletBinding()] param([AllowNull()] [object] $Parsed)
    $attention = if ($Parsed) { $Parsed.PSObject.Properties['Attention'] }
    if (-not $attention) { return , @($Parsed) }
    $source = @($attention.Value | ForEach-Object {
            $declaration = $_.PSObject.Properties['Declaration']
            if ($declaration) { $declaration.Value } } | Where-Object { $null -ne $_ })
    if ($source.Count -eq 0) { throw 'declare input has no Declaration to import.' }
    , $source
}
Export-ModuleMember -Function Get-NRFieldTable, ConvertTo-NRDeclaredSetEntry, Get-NRDeclarationIdentity,
ConvertTo-NRDeclarationEntry, Read-NRDeclarationFile, Get-NRDeclarationSection, Get-NRDeclarationError,
Get-NRDeclarationDiff, Get-NRDeclarationSnippet, Get-NRRealizeCommand, Get-NRDeclaredSetItem, Invoke-NRDeclare, Get-NRAllowedField
