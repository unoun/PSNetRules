# Capture post-processing (spec sections 2, 4, 7, 8): normalize an
# enumerated inventory into rule records and apply policy to them.
Set-StrictMode -Version Latest
foreach ($moduleName in 'Config', 'Template', 'Policy', 'Records') {
    Import-Module (Join-Path $PSScriptRoot "PSNetRules.$moduleName.psm1") -DisableNameChecking
}
$script:NRSnapshotSchemaVersion = 1
# Store/CIM bookkeeping, not rule content: excluded from deviation
# comparison (PersistentStore always differs from baseline in these).
$script:NRStoreMetadataField = @(
    'Name', 'InstanceID', 'PolicyStore', 'PolicyStoreSource',
    'PolicyStoreSourceType', 'PrimaryStatus', 'Status', 'EnforcementStatus',
    'PSComputerName', 'CimClass', 'CimInstanceProperties', 'CimSystemProperties'
)
$script:NRResourceRefPattern = '^@\{(?<full>[^_]+)_[^?]+\?'
function Get-NRHash {
    [CmdletBinding()] [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}
function Get-NRGroupPackageName {
    # Package name in a Group resource reference, for every rule.
    [CmdletBinding()] [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Raw)
    if ($Raw.group -match $script:NRResourceRefPattern) { $Matches.full } else { '' }
}
function ConvertTo-NRRuleRecord {
    [CmdletBinding()] [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [hashtable] $Raw,
        [Parameter(Mandatory)] [bool] $InSystemDefaults
    )
    $record = @{
        name                 = $Raw.name
        displayName          = $Raw.displayName
        group                = $Raw.group
        inSystemDefaults     = $InSystemDefaults
        hasPackage           = [bool]$Raw.package
        hasPackageFamilyName = [bool]$Raw.packageFamilyName
        hasGroupPackageName  = [bool](Get-NRGroupPackageName -Raw $Raw)
        enabled              = [bool]$Raw.enabled
        direction            = $Raw.direction
        action               = $Raw.action
        profile              = @($Raw.profile)
        owner                = $Raw.owner
        ownerKind            = Get-NROwnerKind -Owner $Raw.owner
        program              = $Raw.program
        package              = $Raw.package
        packageFamilyName    = [string]$Raw.packageFamilyName
        groupPackageName     = Get-NRGroupPackageName -Raw $Raw
        protocol             = $Raw.protocol
        localPort            = @($Raw.localPort) -join ','
        remotePort           = @($Raw.remotePort) -join ','
        remoteAddress        = @($Raw.remoteAddress) -join ','
        interfaceAlias       = @($Raw.interfaceAlias) -join ','
        service              = $Raw.service
        fields               = $Raw.fields
    }
    # Class/template key wait for policy evaluation in Get-NRSnapshot.
    $record.class = $null; $record.templateKey = $null
    $fieldText = foreach ($key in $Raw.fields.Keys) { "$key=$($Raw.fields[$key])" }
    $record.fieldsHash = Get-NRHash -Text ($fieldText -join "`n")
    $record
}
function Get-NRDeviation {
    [CmdletBinding()] param(
        [Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [hashtable] $Baseline,
        [Parameter(Mandatory)] [bool] $Full
    )
    $changedFields = @()
    if ($Full) {
        $changedFields = @(
            foreach ($key in $Rule.fields.Keys) {
                if ($key -in $script:NRStoreMetadataField) { continue }
                if ($Rule.fields[$key] -ne $Baseline.fields[$key]) { $key }
            }
        )
    }
    [pscustomobject]@{
        EnabledDiffers  = $Rule.enabled -ne $Baseline.enabled
        BaselineEnabled = $Baseline.enabled
        ChangedFields   = $changedFields
    }
}
function Test-NRFullCheckDue {
    [CmdletBinding()] param(
        [AllowNull()] [object] $Summary,
        [Parameter(Mandatory)] [string] $OsBuild,
        [Parameter(Mandatory)] [string] $PolicyHash,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $DeclarationHash,
        [Parameter(Mandatory)] [DateTimeOffset] $Now,
        [bool] $Manual = $false,
        [bool] $UndeclaredEnabledDeviation = $false,
        [int] $IntervalDays = 30
    )
    $reasons = [System.Collections.Generic.List[string]]::new()
    if ($Manual) { $reasons.Add('manual') }
    if ($UndeclaredEnabledDeviation) { $reasons.Add('undeclared-enabled-deviation') }
    if (-not $Summary -or -not $Summary.LastFullCheck) {
        $reasons.Add('no-previous-full-check')
    } else {
        $last = [DateTimeOffset]::Parse([string]$Summary.LastFullCheck)
        if (($Now - $last).TotalDays -ge $IntervalDays) { $reasons.Add('interval-elapsed') }
        if ($Summary.LastOsBuild -ne $OsBuild) { $reasons.Add('os-build-changed') }
        if ($Summary.LastPolicyHash -ne $PolicyHash) { $reasons.Add('policy-changed') }
        if ($Summary.LastDeclarationHash -ne $DeclarationHash) { $reasons.Add('declarations-changed') }
    }
    [pscustomobject]@{ Due = $reasons.Count -gt 0; Reasons = $reasons.ToArray() }
}
function Get-NRTemplateSummary {
    [CmdletBinding()] [OutputType([hashtable])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] $Records)
    $byTemplate = Get-NRGroupByKey -Rules $Records -KeyOf { param($Rule) $Rule.templateKey }
    foreach ($key in $byTemplate.Keys) {
        $group = $byTemplate[$key]
        $hashes = @($group | ForEach-Object { $_.fieldsHash } | Sort-Object)
        @{
            key   = $key
            class = $group[0].class
            count = $group.Count
            hash  = Get-NRHash -Text ($hashes -join ',')
        }
    }
}
function Get-NRDeviationOrMissing {
    # No baseline rule is itself a deviation (BaselineEnabled null).
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Rule,
        [Parameter(Mandatory)] [hashtable] $BaselineByName, [Parameter(Mandatory)] [bool] $Full)
    if ($BaselineByName.ContainsKey($Rule.name)) {
        Get-NRDeviation -Rule $Rule -Baseline $BaselineByName[$Rule.name] -Full $Full
    } else {
        [pscustomobject]@{ EnabledDiffers = $false; BaselineEnabled = $null; ChangedFields = @() }
    }
}
function Get-NRInventoryList {
    [CmdletBinding()] param([Parameter(Mandatory)] [hashtable] $Inventory,
        [Parameter(Mandatory)] [string] $Key)
    if ($Inventory.ContainsKey($Key)) { @($Inventory[$Key]) } else { @() }
}
function Get-NRSnapshot {
    [CmdletBinding()] [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [hashtable] $Inventory,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Policy,
        [Parameter(Mandatory)] [bool] $FullCheck
    )
    $baselineByName = @{}
    foreach ($raw in @($Inventory['systemDefaults'])) {
        $baselineByName[$raw.name] = ConvertTo-NRRuleRecord -Raw $raw -InSystemDefaults $true
    }
    $records = foreach ($raw in @($Inventory['rules'])) {
        $record = ConvertTo-NRRuleRecord -Raw $raw -InSystemDefaults $baselineByName.ContainsKey($raw.name)
        $disposition = Get-NRDisposition -Rule $record -Policy $Policy
        $record.class = $disposition.Class
        $record.identity = $disposition.Identity; $record.garbage = $disposition.Garbage
        $record.summary = $disposition.Summary
        $record.templateKey = Get-NRTemplateKey -Rule $record
        $record.policyId = $disposition.PolicyId
        $record.disposition = $disposition.Disposition
        $record.anomalies = @($disposition.Anomalies)
        $record.deviation = if ($disposition.Disposition -eq 'deviation') {
            Get-NRDeviationOrMissing -Rule $record -BaselineByName $baselineByName -Full $FullCheck
        }
        $record
    }
    $records = @($records)
    $counts = @{}
    for ($index = 0; $index -lt $records.Count; $index++) {
        $class = $records[$index].class
        $counts[$class] = 1 + [int]$counts[$class]
    }
    $classCounts = [ordered]@{}
    foreach ($name in $counts.Keys | Sort-Object) {
        $classCounts[$name] = $counts[$name]
    }
    $baselineText = foreach ($name in $baselineByName.Keys | Sort-Object) {
        "$name=$($baselineByName[$name].fieldsHash)"
    }
    @{
        schemaVersion        = $script:NRSnapshotSchemaVersion
        capturedAt           = $Inventory.capturedAt
        osBuild              = $Inventory.osBuild
        fullCheck            = $FullCheck
        classCounts          = $classCounts
        summaryClasses       = @($Policy['classDefinitions'] | Where-Object { $_['summary']['countDelta'] } | ForEach-Object { $_.class } | Select-Object -Unique)
        baselineHash         = Get-NRHash -Text ($baselineText -join "`n")
        rules                = @($records)
        profiles             = @($Inventory.profiles)
        activeProfiles       = @(Get-NRInventoryList -Inventory $Inventory -Key 'activeProfiles')
        nrpt                 = @($Inventory.nrpt)
        dynamicKeywords      = @($Inventory.dynamicKeywords)
        packages             = @($Inventory.packages)
        externalRules        = @(Get-NRInventoryList -Inventory $Inventory -Key 'externalRules')
        interfaces      = @(Get-NRInventoryList -Inventory $Inventory -Key 'interfaces'); services = @(Get-NRInventoryList -Inventory $Inventory -Key 'services')
        hnsNetworks          = @(Get-NRInventoryList -Inventory $Inventory -Key 'hnsNetworks')
        appContainerMappings = @(Get-NRInventoryList -Inventory $Inventory -Key 'appContainerMappings')
        appContainerUser     = [string]$Inventory['appContainerUser']
    }
}
function Invoke-NRCapture {
    # are deliberately not done here.
    [CmdletBinding(SupportsShouldProcess)] param(
        [Parameter(Mandatory)] [hashtable] $Inventory,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Policy,
        [Parameter(Mandatory)] [object] $ConfigPath,
        [AllowEmptyString()] [string] $DeclarationHash = '',
        [bool] $ManualFullCheck = $false,
        [AllowEmptyCollection()] [array] $DeclaredDeviation = @(),
        [int] $FullCheckIntervalDays = 30
    )
    $policyHash = Get-NRHash -Text ($Policy | ConvertTo-Json -Compress -Depth 8)
    $summary = Get-NRRecordSummary -Record @(Read-NRRecord -Path $ConfigPath.Records)
    $quick = Get-NRSnapshot -Inventory $Inventory -Policy $Policy -FullCheck $false
    $declaredNames = @($DeclaredDeviation | ForEach-Object { $_.name })
    $undeclared = @($quick['rules'] | Where-Object {
            $_.deviation -and $_.deviation.EnabledDiffers -and $_.name -notin $declaredNames
        }).Count -gt 0
    $decision = Test-NRFullCheckDue -Summary $summary -OsBuild $Inventory.osBuild -PolicyHash $policyHash -DeclarationHash $DeclarationHash `
        -Now ([DateTimeOffset]::Parse($Inventory.capturedAt)) -Manual $ManualFullCheck -UndeclaredEnabledDeviation $undeclared -IntervalDays $FullCheckIntervalDays
    $snapshot = $quick
    if ($decision.Due) {
        $snapshot = Get-NRSnapshot -Inventory $Inventory -Policy $Policy -FullCheck $true
    }
    $snapshot.previousExternalKeys = $summary.LastExternalKeys
    $snapshot.previousClassCounts = $summary.LastClassCounts
    $snapshot.previousBaselineHash = $summary.LastBaselineHash
    $snapshot.policyHash = $policyHash
    $snapshot.declarationHash = $DeclarationHash
    if ($PSCmdlet.ShouldProcess($ConfigPath.ConfigDir, 'Write snapshot and append record')) {
        Write-NRAtomicFile -Path $ConfigPath.Snapshot -Content ($snapshot | ConvertTo-Json -Depth 8)
        Add-NRRecord -Path $ConfigPath.Records -Record @{
            type             = 'capture'
            timestamp        = $Inventory.capturedAt
            osBuild          = $Inventory.osBuild
            fullCheck        = $decision.Due
            fullCheckReasons = $decision.Reasons
            policyHash       = $policyHash
            declarationHash  = $DeclarationHash
            baselineHash     = $snapshot.baselineHash
            classCounts      = $snapshot.classCounts
            templates        = @(Get-NRTemplateSummary -Records @($snapshot['rules']))
            externalKeys     = @($snapshot.externalRules |
                    ForEach-Object { Get-NRExternalRuleKey -Rule $_ } |
                    Select-Object -Unique)
        }
    }
    [pscustomobject]@{
        Snapshot  = $snapshot
        FullCheck = $decision
    }
}
Export-ModuleMember -Function Get-NRHash, Get-NRGroupPackageName, ConvertTo-NRRuleRecord,
Get-NRDeviation, Test-NRFullCheckDue, Get-NRSnapshot, Invoke-NRCapture
