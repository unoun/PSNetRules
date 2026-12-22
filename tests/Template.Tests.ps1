Import-Module "$PSScriptRoot/../src/PSNetRules.psm1" -DisableNameChecking
InModuleScope PSNetRules {
    BeforeAll {
        . "$PSScriptRoot/Common/Reload-PSNetRulesParts.ps1"
    }

    Describe 'ConvertTo-NRProgramTemplate' {
        It 'replaces a pure version segment' {
            ConvertTo-NRProgramTemplate -Program 'C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.61\msedgewebview2.exe' |
                Should-Be 'c:\program files (x86)\microsoft\edgewebview\application\*\msedgewebview2.exe'
        }
        It 'does not replace digit-mixed segments' {
            ConvertTo-NRProgramTemplate -Program 'C:\Program Files\Microsoft Office\root\Office16\outlook.exe' |
                Should-Be 'c:\program files\microsoft office\root\office16\outlook.exe'
        }
        It 'normalizes the WindowsApps package full name' {
            ConvertTo-NRProgramTemplate -Program 'C:\Program Files\WindowsApps\MSTeams_24295.605.3225.8804_x64__8wekyb3d8bbwe\ms-teams.exe' |
                Should-Be 'c:\program files\windowsapps\*\ms-teams.exe'
        }
        It 'keeps a plain path lowercased' {
            ConvertTo-NRProgramTemplate -Program 'C:\Foo\Bar.exe' | Should-Be 'c:\foo\bar.exe'
        }
    }

    Describe 'Get-NROwnerKind' {
        It 'maps owner values' {
            Get-NROwnerKind -Owner $null | Should-Be 'none'
            Get-NROwnerKind -Owner '' | Should-Be 'none'
            Get-NROwnerKind -Owner 'S-1-5-18' | Should-Be 'system'
            Get-NROwnerKind -Owner 'S-1-5-21-1-2-3-1001' | Should-Be 'user'
        }
    }

    Describe 'Get-NRTemplateKey' {
        It 'builds a key from the normalized program' {
            $rule = @{
                class = 'guid-program'; direction = 'Inbound'; action = 'Allow'; protocol = 'UDP'
                localPort = '5353'; remoteAddress = 'Any'; profile = @('Any')
                program = 'C:\Edge\158.0.4370.61\msedge.exe'; name = '{X}'; packageFamilyName = ''; groupPackageName = ''
                ownerKind = 'none'; identity = @{ target = 'program' }
            }
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'guid-program|Inbound|Allow|UDP|5353|Any|Any|none|c:\edge\*\msedge.exe'
        }
        It 'uses the identity target field, not the class name' {
            $rule = @{
                class = 'capability'; direction = 'Outbound'; action = 'Allow'; protocol = 'Any'
                localPort = 'Any'; remoteAddress = 'Any'; profile = @('Domain', 'Private')
                program = 'Any'; name = 'X-Out-Allow-AllCapabilities'; packageFamilyName = 'Microsoft.Foo_abc'; groupPackageName = 'Microsoft.Foo'
                ownerKind = 'system'; identity = @{ target = 'packageFamilyName' }
            }
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'capability|Outbound|Allow|Any|Any|Any|Domain,Private|system|microsoft.foo_abc'
            $rule.class = 'renamed-class'
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'renamed-class|Outbound|Allow|Any|Any|Any|Domain,Private|system|microsoft.foo_abc'
            $rule.identity = @{ target = 'groupPackageName' }
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'renamed-class|Outbound|Allow|Any|Any|Any|Domain,Private|system|microsoft.foo'
        }
        It 'separates capability templates by owner kind' {
            $rule = @{
                class = 'capability'; direction = 'Outbound'; action = 'Allow'; protocol = 'Any'
                localPort = 'Any'; remoteAddress = 'Any'; profile = @('Any')
                program = 'Any'; name = 'X-Out-Allow-AllCapabilities'
                packageFamilyName = 'Microsoft.Foo_abc'; groupPackageName = 'Microsoft.Foo'; ownerKind = 'system'
                identity = @{ target = 'packageFamilyName' }
            }
            $systemKey = Get-NRTemplateKey -Rule $rule
            $rule.ownerKind = 'user'
            Get-NRTemplateKey -Rule $rule | Should-NotBe $systemKey
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'capability|Outbound|Allow|Any|Any|Any|Any|user|microsoft.foo_abc'
        }
        It 'collapses concrete remote addresses to a range category' {
            $rule = @{
                class = 'guid-program'; direction = 'Inbound'; action = 'Allow'
                protocol = 'TCP'; localPort = 'Any'; profile = @('Any')
                program = 'C:\Foo\bar.exe'; name = '{X}'; packageFamilyName = ''; groupPackageName = ''
                ownerKind = 'none'; remoteAddress = '192.0.2.1'; identity = @{ target = 'program' }
            }
            $specific = Get-NRTemplateKey -Rule $rule
            $specific | Should-Be 'guid-program|Inbound|Allow|TCP|Any|specific|Any|none|c:\foo\bar.exe'
            $rule.remoteAddress = '198.51.100.0/24,203.0.113.1-203.0.113.9'
            Get-NRTemplateKey -Rule $rule | Should-Be $specific
            $rule.remoteAddress = 'localsubnet,192.0.2.1,198.51.100.1'
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'guid-program|Inbound|Allow|TCP|Any|LocalSubnet,specific|Any|none|c:\foo\bar.exe'
            $rule.remoteAddress = 'PlayToDevice'
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'guid-program|Inbound|Allow|TCP|Any|PlayToDevice|Any|none|c:\foo\bar.exe'
        }
        It 'uses the display name when identity targets it' {
            $rule = @{
                class = 'residual'; direction = 'Inbound'; action = 'Allow'; protocol = 'TCP'
                localPort = '32683'; remoteAddress = 'Any'; profile = @('Any')
                program = 'Any'; name = '{11111111-1111-1111-1111-111111111111}'
                displayName = '  MSI Center  '; packageFamilyName = ''; groupPackageName = ''; ownerKind = 'none'
                identity = @{ target = 'displayName'; fallback = 'name' }
            }
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'residual|Inbound|Allow|TCP|32683|Any|Any|none|msi center'
            $rule.name = '{22222222-2222-2222-2222-222222222222}'
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'residual|Inbound|Allow|TCP|32683|Any|Any|none|msi center'
            $rule.displayName = 'C:\App\1.2.3\Tool'
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'residual|Inbound|Allow|TCP|32683|Any|Any|none|c:\app\1.2.3\tool'
        }
        It 'falls back when the identity target is empty' {
            $rule = @{
                class = 'residual'; direction = 'Inbound'; action = 'Allow'; protocol = 'TCP'
                localPort = '32683'; remoteAddress = 'Any'; profile = @('Any')
                program = 'Any'; name = '{ABC}'; displayName = '  '; packageFamilyName = ''; groupPackageName = ''; ownerKind = 'none'
                identity = @{ target = 'displayName'; fallback = 'name' }
            }
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'residual|Inbound|Allow|TCP|32683|Any|Any|none|{abc}'
        }
        It 'defaults to the name without identity data' {
            $rule = @{
                class = 'inbox'; direction = 'Inbound'; action = 'Allow'; protocol = 'TCP'
                localPort = '3389'; remoteAddress = 'Any'; profile = @('Any')
                program = 'System'; name = 'RemoteDesktop-UserMode-In-TCP'; packageFamilyName = ''; groupPackageName = ''
                ownerKind = 'none'
            }
            Get-NRTemplateKey -Rule $rule |
                Should-Be 'inbox|Inbound|Allow|TCP|3389|Any|Any|none|remotedesktop-usermode-in-tcp'
        }
    }

    Describe 'Get-NRExternalRuleKey' {
        It 'identifies by source, display name, and direction, not GUID name' {
            $first = @{ name = '{11111111-1111-1111-1111-111111111111}'
                displayName = 'ICS DHCP'; group = '@ipnathlp.dll,-140'
                direction = 'Inbound'; source = 'Dynamic'
            }
            $recreated = @{ name = '{22222222-2222-2222-2222-222222222222}'
                displayName = 'ICS DHCP'; group = '@ipnathlp.dll,-140'
                direction = 'Inbound'; source = 'Dynamic'
            }
            Get-NRExternalRuleKey -Rule $first |
                Should-Be 'Dynamic|@ipnathlp.dll,-140|ICS DHCP|Inbound'
            Get-NRExternalRuleKey -Rule $recreated |
                Should-Be (Get-NRExternalRuleKey -Rule $first)
            $otherGroup = @{ name = $first.name; displayName = 'ICS DHCP'
                group = '@other.dll,-1'; direction = 'Inbound'; source = 'Dynamic'
            }
            Get-NRExternalRuleKey -Rule $otherGroup |
                Should-NotBe (Get-NRExternalRuleKey -Rule $first)
        }
    }
}
