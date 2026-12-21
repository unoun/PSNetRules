# Report generation (spec sections 5, 11, 14): attention items shown
# individually, everything else as summary counts. Each attention item
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'PSNetRules.Template.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'PSNetRules.Declaration.psm1') -DisableNameChecking
function Get-NRSeverity {
    # Report tiers: attention (individual), summary (counts), none (silent).
    [CmdletBinding()] [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [string] $Disposition,
        [Parameter(Mandatory)] [bool] $Declared,
        [Parameter(Mandatory)] [bool] $IsNew)
    if ($Declared) { 'none'; return }
    if ($Disposition -eq 'ignore') { 'summary'; return }
    # Only an enabled Allow opens anything.
    $opens = $Rule['enabled'] -and $Rule['action'] -eq 'Allow' -and
        $Rule['direction'] -eq 'Inbound'
    if ($opens -and ($IsNew -or ($Rule['program'] -eq 'Any' -and
                $Rule['localPort'] -ne 'Any'))) { 'attention'; return }
    'summary'
}
function Get-NRAttentionItem {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [string] $Detail,
        [string] $Snippet = '',
        [string] $Command = '',
        [AllowNull()] [object] $Declaration = $null
    )
    [pscustomobject]@{
        Kind        = $Kind
        Name        = $Name
        Detail      = $Detail
        Snippet     = $Snippet
        Command     = $Command
        Declaration = $Declaration
    }
}
function Get-NRDeviationItemForRule {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [AllowNull()] [object] $Declared
    )
    if ($null -eq $Rule.deviation.BaselineEnabled) {
        Get-NRAttentionItem -Kind 'deviation-baseline-missing' -Name $Rule.name `
            -Detail 'No baseline rule in SystemDefaults; deviation cannot be compared'
        return
    }
    if ($Rule.deviation.EnabledDiffers -and -not $Declared) {
        $declaration = [ordered]@{
            kind = 'deviation'; policy = $Rule.policyId
            name = $Rule.name; enabled = $Rule.enabled }
        Get-NRAttentionItem -Kind 'undeclared-deviation' -Name $Rule.name `
            -Detail "Enabled is $($Rule.enabled), baseline is $($Rule.deviation.BaselineEnabled)" `
            -Snippet ($declaration | ConvertTo-Json -Compress) `
            -Declaration ([pscustomobject]$declaration) `
            -Command "Set-NetFirewallRule -Name '$($Rule.name)' -Enabled $($Rule.deviation.BaselineEnabled)"
    }
    if ($Declared -and $Rule.enabled -ne $Declared['enabled']) {
        Get-NRAttentionItem -Kind 'declared-deviation-not-realized' -Name $Rule.name `
            -Detail "Declared Enabled=$($Declared['enabled']) but actual is $($Rule.enabled)" `
            -Command "Set-NetFirewallRule -Name '$($Rule.name)' -Enabled $($Declared['enabled'])"
    }
    $otherFields = @($Rule.deviation.ChangedFields | Where-Object { $_ -ne 'Enabled' })
    if ($otherFields.Count -gt 0) {
        Get-NRAttentionItem -Kind 'undeclared-field-deviation' -Name $Rule.name `
            -Detail "Fields differ from baseline: $($otherFields -join ', ')"
    }
}
function Get-NRDeviationItem {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Deviation
    )
    $declaredByName = @{}
    foreach ($item in $Deviation) { $declaredByName[$item['name']] = $item }
    foreach ($rule in $Rules) {
        if ($rule.deviation) {
            Get-NRDeviationItemForRule -Rule $rule -Declared $declaredByName[$rule.name]
        }
    }
    $presentNames = @($Rules | ForEach-Object { $_.name })
    foreach ($item in $Deviation) {
        if ($item['name'] -notin $presentNames) {
            Get-NRAttentionItem -Kind 'orphan-declaration' -Name $item['name'] `
                -Detail 'Declared deviation target no longer exists; remove the declaration manually'
        }
    }
}
function Get-NRDuplicateItem {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowEmptyCollection()] $Rules)
    $byTemplate = Get-NRGroupByKey -Rules $Rules -KeyOf { param($Rule) $Rule.templateKey }
    foreach ($key in $byTemplate.Keys) {
        $group = $byTemplate[$key]
        if ($group.Count -gt 1) {
            Get-NRAttentionItem -Kind 'duplicate-template' -Name $group[0].name `
                -Detail "Template has $($group.Count) instances: $key"
        }
    }
}
function Get-NRRuleAttentionItem {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $AcceptedKey,
        [Parameter(Mandatory)] [hashtable] $TemplateFirstSeen,
        [Parameter(Mandatory)] [string] $CapturedAt
    )
    foreach ($anomaly in @($Rule.anomalies)) {
        Get-NRAttentionItem -Kind 'class-anomaly' -Name $Rule.name `
            -Detail "$($Rule.class) rule has anomalous attribute: $anomaly"
    }
    $declared = $Rule.templateKey -in $AcceptedKey
    $isNew = $TemplateFirstSeen.ContainsKey($Rule.templateKey) -and
        $TemplateFirstSeen[$Rule.templateKey] -eq $CapturedAt
    $severity = Get-NRSeverity -Rule $Rule -Disposition $Rule.disposition `
        -Declared $declared -IsNew $isNew
    if ($severity -eq 'attention') {
        $kind = if ($isNew) { 'new-inbound-allow' } else { 'any-program-port' }
        $declaration = [ordered]@{
            kind = 'accepted'; templateKey = $Rule.templateKey }
        Get-NRAttentionItem -Kind $kind -Name $Rule.name `
            -Detail "$($Rule.class) $($Rule.direction) $($Rule.protocol) port $($Rule.localPort) program $($Rule.program)" `
            -Snippet ($declaration | ConvertTo-Json -Compress) `
            -Declaration ([pscustomobject]$declaration) `
            -Command "Disable-NetFirewallRule -Name '$($Rule.name)'"
    }
}
function Get-NRRuleItem {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] $Rules,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $AcceptedKey,
        [Parameter(Mandatory)] [hashtable] $TemplateFirstSeen,
        [Parameter(Mandatory)] [string] $CapturedAt
    )
    foreach ($rule in $Rules) {
        Get-NRRuleAttentionItem -Rule $rule -AcceptedKey $AcceptedKey `
            -TemplateFirstSeen $TemplateFirstSeen -CapturedAt $CapturedAt
    }
    Get-NRDuplicateItem -Rules $Rules
}
function Get-NRExternalAttentionItem {
    # Compared by source + Group + DisplayName + Direction, not by Name:
    # Dynamic (ICS) rules are recreated under fresh GUID names, and the same
    # applies to any store whose names churn. A $null previous set means
    # no earlier capture recorded keys (first capture, or records from
    # before externalKeys existed); nothing is flagged then, so the
    # first capture after upgrading does not manufacture attention.
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $External,
        [AllowNull()] [AllowEmptyCollection()] [array] $PreviousKey
    )
    if ($null -eq $PreviousKey) { return }
    $seen = @()
    foreach ($rule in $External) {
        $key = Get-NRExternalRuleKey -Rule $rule
        if ($key -notin $PreviousKey -and $key -notin $seen -and
            $rule.direction -eq 'Inbound' -and
            $rule.action -eq 'Allow' -and $rule.enabled) {
            $seen += $key
            Get-NRAttentionItem -Kind 'new-external-inbound-allow' -Name $rule.name `
                -Detail "New $($rule.source)-derived Inbound Allow rule '$($rule.displayName)' (not managed)"
        }
    }
}
function Get-NRExternalRemovedCount {
    # Keys present last capture and absent now. A $null previous set
    # (first capture or old-format records) removes nothing by
    # definition; there is no baseline to have removed from.
    [CmdletBinding()] [OutputType([int])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $External,
        [AllowNull()] [AllowEmptyCollection()] [array] $PreviousKey
    )
    if ($null -eq $PreviousKey) { 0; return }
    $currentKey = @($External |
        ForEach-Object { Get-NRExternalRuleKey -Rule $_ })
    @($PreviousKey | Where-Object { $_ -notin $currentKey }).Count
}
function ConvertTo-NREntryHashtable {
    [CmdletBinding()] param([Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Entry)
    foreach ($item in $Entry) {
        if ($item -is [System.Collections.IDictionary]) { $item; continue }
        $converted = [ordered]@{}
        foreach ($property in $item.PSObject.Properties) {
            $converted[$property.Name] = $property.Value
        }
        $converted
    }
}
function Get-NRProfileActiveDiff {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Snapshot)
    if (-not $Snapshot.ContainsKey('activeProfiles') -or -not $Snapshot.ContainsKey('profiles')) { return }
    $active = @{}
    foreach ($entry in @(ConvertTo-NREntryHashtable -Entry @($Snapshot['activeProfiles']))) {
        $active[$entry.name] = $entry
    }
    foreach ($entry in @(ConvertTo-NREntryHashtable -Entry @($Snapshot['profiles']))) {
        if (-not $active.ContainsKey($entry.name)) { continue }
        $diff = @(Get-NRDeclarationDiff -Declared $entry -Actual $active[$entry.name])
        if ($diff.Count -gt 0) { "$($entry.name): $($diff -join '; ')" }
    }
}
function Get-NRDynamicUndeclared {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Snapshot, [Parameter(Mandatory)] [object] $Declaration)
    $declared = @(Get-NRDeclarationSection -Declaration $Declaration `
            -Kind dynamicKeyword | ForEach-Object {
            Get-NRDeclarationIdentity -Kind dynamicKeyword -Entry $_ })
    $actual = @(if ($Snapshot.ContainsKey('dynamicKeywords')) {
            ConvertTo-NREntryHashtable -Entry @($Snapshot['dynamicKeywords']) })
    foreach ($entry in $actual) {
        $identity = Get-NRDeclarationIdentity -Kind dynamicKeyword -Entry $entry
        if ($identity -notin $declared) {
            $snippet = Get-NRDeclarationSnippet -Kind dynamicKeyword -Entry $entry
            [pscustomobject]@{
                Keyword = $entry.keyword
                Snippet = $snippet | ConvertTo-Json -Compress -Depth 4
                Declaration = [pscustomobject]$snippet
            }
        }
    }
}
function Get-NRReportSummaryDelta {
    # Summary-tier changes against the previous capture (spec section
    # 11): new Outbound templates, capability count delta, and whether
    # the SystemDefaults baseline itself changed. No previous capture
    # means no delta is claimed.
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Snapshot,
        [Parameter(Mandatory)] [hashtable] $FirstSeen)
    $outboundNew = @($Snapshot['rules'] | Where-Object {
            $_.direction -eq 'Outbound' -and $_.disposition -ne 'ignore' -and
            $FirstSeen[$_.templateKey] -eq $Snapshot.capturedAt } |
        ForEach-Object { $_.templateKey } | Select-Object -Unique).Count
    $previous = $null; $baselineChanged = $false
    if ($Snapshot.ContainsKey('previousClassCounts') -and
        $Snapshot.previousClassCounts) {
        $previous = [int]$Snapshot.previousClassCounts.capability
    }
    if ($Snapshot.ContainsKey('previousBaselineHash') -and
        $Snapshot.previousBaselineHash) {
        $baselineChanged = $Snapshot.previousBaselineHash -ne $Snapshot.baselineHash
    }
    [pscustomobject]@{
        OutboundNew = $outboundNew
        CapabilityDelta = if ($null -eq $previous) { $null }
            else { [int]$Snapshot.classCounts.capability - $previous }
        BaselineChanged = $baselineChanged
    }
}
function Get-NRReport {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Snapshot,
        [Parameter(Mandatory)] [object] $Declaration,
        [AllowNull()] [object] $RecordSummary
    )
    $firstSeen = @{}
    if ($RecordSummary) {
        foreach ($key in $RecordSummary.Templates.Keys) {
            $firstSeen[$key] = $RecordSummary.Templates[$key].FirstSeen
        }
    }
    $acceptedKeys = @(Get-NRDeclarationSection -Declaration $Declaration -Kind accepted |
        ForEach-Object { $_['templateKey'] })
    $external = @(if ($Snapshot.ContainsKey('externalRules')) { $Snapshot.externalRules })
    $previousExternal = if ($Snapshot.ContainsKey('previousExternalKeys')) {
        $Snapshot.previousExternalKeys
    }
    $externalAttention = @(Get-NRExternalAttentionItem -External $external `
            -PreviousKey $previousExternal)
    $externalCounts = [ordered]@{}
    foreach ($group in $external | Group-Object source) {
        $externalCounts[$group.Name] = $group.Count
    }
    $declaredSet = @(
        foreach ($kind in 'profile', 'nrpt', 'dynamicKeyword') {
            $section = switch ($kind) {
                'profile' { 'profiles' } 'nrpt' { 'nrpt' }
                'dynamicKeyword' { 'dynamicKeywords' } }
            $actual = @(if ($Snapshot.ContainsKey($section)) {
                    ConvertTo-NREntryHashtable -Entry @($Snapshot[$section]) })
            Get-NRDeclaredSetItem -Kind $kind -Actual $actual `
                -Declared @(Get-NRDeclarationSection -Declaration $Declaration -Kind $kind)
        }
    )
    $attention = @(
        $declaredSet
        Get-NRDeviationItem -Rules @($Snapshot['rules']) -Deviation @(Get-NRDeclarationSection -Declaration $Declaration -Kind deviation)
        Get-NRRuleItem -Rules @($Snapshot['rules']) -AcceptedKey $acceptedKeys `
            -TemplateFirstSeen $firstSeen -CapturedAt $Snapshot.capturedAt
        $externalAttention
    )
    $summary = [ordered]@{
        capturedAt   = $Snapshot.capturedAt
        fullCheck    = $Snapshot.fullCheck
        classCounts  = $Snapshot.classCounts
        ruleCount    = @($Snapshot['rules']).Count
        nrptCount    = @($Snapshot['nrpt']).Count
        packageCount = @($Snapshot['packages']).Count
        externalCounts = $externalCounts
        externalRemoved = Get-NRExternalRemovedCount -External $external `
            -PreviousKey $previousExternal
        profileActiveDiff = @(Get-NRProfileActiveDiff -Snapshot $Snapshot)
        dynamicUndeclared = @(Get-NRDynamicUndeclared -Snapshot $Snapshot `
                -Declaration $Declaration)
        delta = Get-NRReportSummaryDelta -Snapshot $Snapshot -FirstSeen $firstSeen
    }
    [pscustomobject]@{
        Attention = $attention
        Summary   = [pscustomobject]$summary
        ExitCode  = if ($attention.Count -gt 0) { 1 } else { 0 }
    }
}
function Format-NRReportSummary {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Report)
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add("Captured: $($Report.Summary.capturedAt)  Rules: $($Report.Summary.ruleCount)  FullCheck: $($Report.Summary.fullCheck)")
    $counts = foreach ($name in $Report.Summary.classCounts.Keys) {
        "$name=$($Report.Summary.classCounts[$name])"
    }
    $lines.Add("Classes: $($counts -join ' ')")
    $external = $Report.Summary.externalCounts
    if ($external.Count -eq 0) { $lines.Add('管理対象外ストア由来: なし') }
    else {
        $parts = foreach ($name in $external.Keys) { "$name $($external[$name])件" }
        $lines.Add("管理対象外ストア由来: $($parts -join '、')" +
            '（PersistentStoreのみ管理しています）')
    }
    if ($Report.Summary.externalRemoved -gt 0) {
        $lines.Add("管理対象外ストア由来の減少: $($Report.Summary.externalRemoved)件")
    }
    foreach ($diff in @($Report.Summary.profileActiveDiff)) {
        $lines.Add("プロファイル実効値の差（ActiveStore）: $diff")
    }
    $delta = $Report.Summary.delta
    if ($delta.OutboundNew -gt 0) {
        $lines.Add("Outbound新規テンプレート: $($delta.OutboundNew)件")
    }
    if ($null -ne $delta.CapabilityDelta -and $delta.CapabilityDelta -ne 0) {
        $lines.Add("capability系の増減: $($delta.CapabilityDelta)件")
    }
    if ($delta.BaselineChanged) {
        $lines.Add('SystemDefaultsベースラインが前回captureから変わっています')
    }
    foreach ($item in @($Report.Summary.dynamicUndeclared)) {
        $lines.Add("未宣言のDynamic Keyword: $($item.Keyword)")
        $lines.Add("  Declare: $($item.Snippet)")
    }
    , $lines
}
function Format-NRReport {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Report)
    $lines = Format-NRReportSummary -Report $Report
    if ($Report.Attention.Count -eq 0) { $lines.Add('Nothing needs attention.') }
    foreach ($item in $Report.Attention) {
        $lines.Add("[$($item.Kind)] $($item.Name)")
        $lines.Add("  $($item.Detail)")
        if ($item.Snippet) { $lines.Add("  Declare: $($item.Snippet)") }
        if ($item.Command) { $lines.Add("  Command: $($item.Command)") }
    }
    $lines -join "`n"
}
Export-ModuleMember -Function Get-NRSeverity, Get-NRReport, Format-NRReport