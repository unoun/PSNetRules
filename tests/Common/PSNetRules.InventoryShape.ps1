# Inventory shape contract (spec section 13): the single definition of what
# Get-NRInventory (src/PSNetRules.Provider.psm1) must return.
#
# The same check runs against both sides of the mock boundary:
#   - unit tests apply it to inventories built from injected fake cmdlets
#     (tests/Provider.Tests.ps1), so a mock cannot silently drift
#     from the shape the implementation consumes;
#   - contract tests apply it to the inventory enumerated from the real
#     Windows cmdlets (contract-tests/PSNetRules.Contract.Tests.ps1),
#     so the real provider cannot silently drift from the shape the mocks
#     promise.
# Capture and everything after it only ever see this shape.
#
# Test-NRInventoryShape returns violation strings as one array (assign it
# directly, do not wrap in @(...)); empty means the shape holds. It never throws on bad input: a malformed inventory is exactly
# what it exists to report.
#
# Shape summary:
#   inventory: hashtable with exactly the keys capturedAt (ISO 8601 string),
#     osBuild (non-empty string), rules / systemDefaults (raw rule arrays),
#     profiles, activeProfiles, nrpt, dynamicKeywords, externalRules
#     (arrays), interfaces / services / hnsNetworks (string arrays of
#     existing names garbage signals check against; empty = unknown),
#     packages (array), appContainerMappings (array of moniker/
#     displayName; capture user's HKCU mappings, empty = unknown),
#     appContainerUser (string, capture user).
#   raw rule: hashtable with exactly the keys name, displayName, group,
#     enabled, direction, action, profile, owner, packageFamilyName,
#     program, package,
#     protocol, localPort, remotePort, remoteAddress, interfaceAlias,
#     service, fields. Strings are never $null (empty string instead),
#     enabled is [bool], direction is Inbound/Outbound, action is
#     Allow/Block, profile/localPort/remotePort/remoteAddress/
#     interfaceAlias are string arrays (possibly empty, never a bare
#     string, never $null), fields is a dictionary of string to string
#     holding every source property, including at least Name, Enabled,
#     Direction, Action, and the Security/InterfaceType filter fields
#     LocalUser, RemoteUser, RemoteMachine, Authentication, Encryption,
#     OverrideBlockRules, InterfaceType. It may hold store metadata (PolicyStoreSource,
#     PolicyStoreSourceType, ...) whose value depends on the store
#     enumerated from; Capture excludes those from deviation comparison.
#     Names are unique within rules and within
#     systemDefaults.
#   profile / activeProfile: name (Domain/Private/Public) plus every
#     profile field: enabled [bool], logMaxSizeKilobytes [number],
#     disabledInterfaceAliases string array, the rest strings.
#     profiles is PersistentStore (declarations are checked against it),
#     activeProfiles is the effective ActiveStore view.
#   nrpt: id plus every NRPT field: namespace / daNameServers /
#     nameServers string arrays, daEnable / dnsSecEnable [bool], the
#     rest strings. Null source values normalize to empty values.
#   dynamicKeyword: id, keyword strings; addresses string array;
#     autoResolve [bool].
#   externalRule: name, displayName, group, direction, action, source
#     strings (source is the PolicyStoreSourceType and never 'Local');
#     enabled [bool]. displayName/group identify the rule across GUID
#     name churn (Dynamic/ICS rules) for change detection.
#   package: name, familyName, fullName, version non-empty strings.

function Get-NRShapeViolation {
    [CmdletBinding()]
    [OutputType([System.Array])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Value,
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string[]] $Key,
        [Parameter(Mandatory)] [hashtable] $Kind
    )
    $violation = [System.Collections.Generic.List[string]]::new()
    if ($Value -isnot [System.Collections.IDictionary]) {
        $violation.Add("$Path is not a hashtable.")
        , $violation.ToArray()
        return
    }
    foreach ($name in $Key) {
        if (-not $Value.Contains($name)) {
            $violation.Add("$Path is missing key '$name'.")
        }
    }
    foreach ($name in $Value.Keys) {
        if ($name -notin $Key) {
            $violation.Add("$Path has unexpected key '$name'.")
        }
    }
    foreach ($name in $Key) {
        if (-not $Value.Contains($name)) { continue }
        $item = $Value[$name]
        switch ($Kind[$name]) {
            'string' {
                if ($item -isnot [string]) {
                    $violation.Add("$Path.$name is not a string.")
                }
            }
            'nonEmptyString' {
                if ($item -isnot [string] -or -not $item) {
                    $violation.Add("$Path.$name is not a non-empty string.")
                }
            }
            'bool' {
                if ($item -isnot [bool]) {
                    $violation.Add("$Path.$name is not a bool.")
                }
            }
            'number' {
                if ($item -isnot [int] -and $item -isnot [long]) {
                    $violation.Add("$Path.$name is not a number.")
                }
            }
            'stringArray' {
                if ($item -is [string] -or $item -isnot [System.Collections.IEnumerable]) {
                    $violation.Add("$Path.$name is not a string array.")
                } else {
                    foreach ($element in $item) {
                        if ($element -isnot [string]) {
                            $violation.Add("$Path.$name has a non-string element.")
                            break
                        }
                    }
                }
            }
            'array' {
                if ($item -is [string] -or $item -isnot [System.Collections.IEnumerable]) {
                    $violation.Add("$Path.$name is not an array.")
                }
            }
            'dictionary' {
                if ($item -isnot [System.Collections.IDictionary]) {
                    $violation.Add("$Path.$name is not a dictionary.")
                }
            }
        }
    }
    , $violation.ToArray()
}

function Test-NRRawRuleShape {
    [CmdletBinding()]
    [OutputType([System.Array])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Rule,
        [Parameter(Mandatory)] [string] $Path
    )
    $key = 'name', 'displayName', 'group', 'enabled', 'direction', 'action',
    'profile', 'owner', 'packageFamilyName', 'program', 'package',
    'protocol', 'localPort',
    'remotePort', 'remoteAddress', 'interfaceAlias', 'service', 'fields'
    $kind = @{
        name = 'nonEmptyString'; displayName = 'string'; group = 'string'
        enabled = 'bool'; direction = 'string'; action = 'string'
        profile = 'stringArray'; owner = 'string'; packageFamilyName = 'string'
        program = 'string'
        package = 'string'; protocol = 'string'; localPort = 'stringArray'
        remotePort = 'stringArray'; remoteAddress = 'stringArray'
        interfaceAlias = 'stringArray'; service = 'string'; fields = 'dictionary'
    }
    $violation = [System.Collections.Generic.List[string]]::new()
    $shapeViolation = Get-NRShapeViolation -Value $Rule -Path $Path `
        -Key $key -Kind $kind
    foreach ($item in $shapeViolation) { $violation.Add($item) }
    if ($Rule -is [System.Collections.IDictionary]) {
        if ($Rule['direction'] -is [string] -and
            $Rule['direction'] -notin 'Inbound', 'Outbound') {
            $violation.Add("$Path.direction is '$($Rule['direction'])'.")
        }
        if ($Rule['action'] -is [string] -and
            $Rule['action'] -notin 'Allow', 'Block') {
            $violation.Add("$Path.action is '$($Rule['action'])'.")
        }
        $fields = $Rule['fields']
        if ($fields -isnot [System.Collections.IDictionary]) {
            $violation.Add("$Path.fields is not a dictionary.")
        } else {
            foreach ($required in 'Name', 'Enabled', 'Direction', 'Action',
                'LocalUser', 'RemoteUser', 'RemoteMachine', 'Authentication',
                'Encryption', 'OverrideBlockRules', 'InterfaceType') {
                if (-not $fields.Contains($required)) {
                    $violation.Add("$Path.fields is missing '$required'.")
                }
            }
            foreach ($name in $fields.Keys) {
                if ($fields[$name] -isnot [string]) {
                    $violation.Add("$Path.fields['$name'] is not a string.")
                    break
                }
            }
        }
    }
    , $violation.ToArray()
}

function Test-NRInventoryShape {
    [CmdletBinding()]
    [OutputType([System.Array])]
    param([Parameter(Mandatory)] [AllowNull()] [object] $Inventory)
    $key = 'capturedAt', 'osBuild', 'rules', 'systemDefaults', 'profiles',
    'activeProfiles', 'nrpt', 'dynamicKeywords', 'externalRules',
    'interfaces', 'services', 'hnsNetworks', 'packages',
    'appContainerMappings', 'appContainerUser'
    $kind = @{
        capturedAt = 'nonEmptyString'; osBuild = 'nonEmptyString'
        rules = 'array'; systemDefaults = 'array'; profiles = 'array'
        activeProfiles = 'array'
        nrpt = 'array'; dynamicKeywords = 'array'; externalRules = 'array'
        interfaces = 'stringArray'; services = 'stringArray'
        hnsNetworks = 'stringArray'; packages = 'array'
        appContainerMappings = 'array'; appContainerUser = 'string'
    }
    $violation = [System.Collections.Generic.List[string]]::new()
    $shapeViolation = Get-NRShapeViolation -Value $Inventory -Path 'inventory' `
        -Key $key -Kind $kind
    foreach ($item in $shapeViolation) { $violation.Add($item) }
    if ($Inventory -isnot [System.Collections.IDictionary]) {
        , $violation.ToArray()
        return
    }
    $parsed = [DateTimeOffset]::MinValue
    if ($Inventory['capturedAt'] -is [string] -and
        -not [DateTimeOffset]::TryParse($Inventory['capturedAt'], [ref]$parsed)) {
        $violation.Add('inventory.capturedAt is not an ISO 8601 timestamp.')
    }
    foreach ($store in 'rules', 'systemDefaults') {
        $seen = @{}
        $index = 0
        if (-not $Inventory.Contains($store)) { continue }
        foreach ($rule in @($Inventory[$store])) {
            $ruleViolation = Test-NRRawRuleShape -Rule $rule `
                -Path "inventory.$store[$index]"
            foreach ($item in $ruleViolation) { $violation.Add($item) }
            if ($rule -is [System.Collections.IDictionary] -and
                $rule['name'] -is [string]) {
                if ($seen.ContainsKey($rule['name'])) {
                    $violation.Add(
                        "inventory.$store has duplicate name '$($rule['name'])'.")
                }
                $seen[$rule['name']] = $true
            }
            $index++
        }
    }
    $profileKey = 'name', 'enabled', 'defaultInboundAction',
    'defaultOutboundAction', 'allowInboundRules',
    'allowLocalFirewallRules', 'allowLocalIPsecRules', 'allowUserApps',
    'allowUserPorts', 'allowUnicastResponseToMulticast',
    'notifyOnListen', 'enableStealthModeForIPsec', 'logFileName',
    'logMaxSizeKilobytes', 'logAllowed', 'logBlocked', 'logIgnored',
    'disabledInterfaceAliases'
    $profileKind = @{
        name = 'string'; enabled = 'bool'
        defaultInboundAction = 'string'; defaultOutboundAction = 'string'
        allowInboundRules = 'string'; allowLocalFirewallRules = 'string'
        allowLocalIPsecRules = 'string'; allowUserApps = 'string'
        allowUserPorts                  = 'string'
        allowUnicastResponseToMulticast = 'string'
        notifyOnListen = 'string'; enableStealthModeForIPsec = 'string'
        logFileName = 'string'; logMaxSizeKilobytes = 'number'
        logAllowed = 'string'; logBlocked = 'string'; logIgnored = 'string'
        disabledInterfaceAliases        = 'stringArray'
    }
    $section = @(
        @{ Name = 'profiles'; Key = $profileKey; Kind = $profileKind }
        @{ Name = 'activeProfiles'; Key = $profileKey; Kind = $profileKind }
        @{
            Name = 'nrpt'
            Key  = 'id', 'namespace', 'ipsecTrustAuthority',
            'daNameServers', 'daEnable', 'daIPsecEncryptionType',
            'daIPsecRequired', 'daProxyServerName', 'daProxyType',
            'nameServers', 'nameEncoding', 'dnsSecEnable',
            'dnsSecIPsecEncryptionType', 'dnsSecIPsecRequired',
            'dnsSecValidationRequired', 'displayName', 'comment'
            Kind = @{
                id = 'string'; namespace = 'stringArray'
                ipsecTrustAuthority       = 'string'
                daNameServers = 'stringArray'; daEnable = 'bool'
                daIPsecEncryptionType     = 'string'
                daIPsecRequired = 'string'; daProxyServerName = 'string'
                daProxyType = 'string'; nameServers = 'stringArray'
                nameEncoding = 'string'; dnsSecEnable = 'bool'
                dnsSecIPsecEncryptionType = 'string'
                dnsSecIPsecRequired       = 'string'
                dnsSecValidationRequired  = 'string'
                displayName = 'string'; comment = 'string'
            }
        }
        @{
            Name = 'dynamicKeywords'
            Key  = 'id', 'keyword', 'addresses', 'autoResolve'
            Kind = @{
                id = 'string'; keyword = 'string'
                addresses = 'stringArray'; autoResolve = 'bool'
            }
        }
        @{
            Name = 'externalRules'
            Key  = 'name', 'displayName', 'group', 'direction', 'action',
            'enabled', 'source'
            Kind = @{
                name = 'nonEmptyString'; displayName = 'string'
                group = 'string'; direction = 'string'
                action = 'string'; enabled = 'bool'; source = 'nonEmptyString'
            }
        }
        @{
            Name = 'appContainerMappings'
            Key  = 'moniker', 'displayName'
            Kind = @{ moniker = 'nonEmptyString'; displayName = 'string' }
        }
        @{
            Name = 'packages'
            Key  = 'name', 'familyName', 'fullName', 'version'
            Kind = @{
                name = 'nonEmptyString'; familyName = 'nonEmptyString'
                fullName = 'nonEmptyString'; version = 'nonEmptyString'
            }
        }
    )
    foreach ($spec in $section) {
        if (-not $Inventory.Contains($spec.Name)) { continue }
        $index = 0
        foreach ($entry in @($Inventory[$spec.Name])) {
            $entryViolation = Get-NRShapeViolation -Value $entry `
                -Path "inventory.$($spec.Name)[$index]" `
                -Key $spec.Key -Kind $spec.Kind
            foreach ($item in $entryViolation) { $violation.Add($item) }
            $index++
        }
    }
    foreach ($profileEntry in @($Inventory['profiles'] | Where-Object { $null -ne $_ })) {
        if ($profileEntry -is [System.Collections.IDictionary] -and
            $profileEntry['name'] -is [string] -and
            $profileEntry['name'] -notin 'Domain', 'Private', 'Public') {
            $violation.Add("inventory.profiles has name '$($profileEntry['name'])'.")
        }
    }
    foreach ($external in @($Inventory['externalRules'] | Where-Object { $null -ne $_ })) {
        if ($external -is [System.Collections.IDictionary] -and
            $external['source'] -eq 'Local') {
            $violation.Add('inventory.externalRules contains a Local rule.')
        }
    }
    , $violation.ToArray()
}

function Test-NRPackageFamilyShape {
    # packageFamilyName is the rule's PackageFamilyName property as-is
    # (never cut from the Name, whose prefix may carry the owner SID),
    # and groupPackageName is the package name in a Group resource
    # reference. Capture records both without classifying the rule.
    [CmdletBinding()]
    [OutputType([System.Array])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Record)
    $violation = [System.Collections.Generic.List[string]]::new()
    foreach ($item in $Record) {
        if ($item['packageFamilyName'] -match 'S-1-\d+(-\d+)+$') {
            $violation.Add(
                "rule '$($item['name'])' packageFamilyName " +
                "'$($item['packageFamilyName'])' still contains an owner SID.")
        }
        $fields = $item['fields']
        if ($fields -is [System.Collections.IDictionary] -and
            $fields.Contains('PackageFamilyName') -and
            [string]$fields['PackageFamilyName'] -ne [string]$item['packageFamilyName']) {
            $violation.Add(
                "rule '$($item['name'])' packageFamilyName " +
                "'$($item['packageFamilyName'])' differs from PackageFamilyName " +
                "'$($fields['PackageFamilyName'])'.")
        }
        if ([string]$item['group'] -match '^@\{([^_]+)_' -and
            [string]$item['groupPackageName'] -ne $Matches[1]) {
            $violation.Add(
                "rule '$($item['name'])' groupPackageName " +
                "'$($item['groupPackageName'])' differs from Group resource " +
                "reference package '$($Matches[1])'.")
        }
    }
    , $violation.ToArray()
}
