---
type: Reference
status: stable
category: Informational
---

# Windows Firewall Rule の構造と通信判定

## Purpose

Windows Defender Firewall の Rule、Filter、Profile の関係と、通信に対する判定の考え方を説明する。

この文書では、`Get-NetFirewallRule` と関連する Filter 取得コマンドレットで参照できるローカル Firewall 設定を中心に扱う。Windows Filtering Platform（WFP）の内部実装を完全に説明するものではなく、Rule を読み解くための概念モデルを示す。

## 1. 全体像

Firewall Rule は、大きく **Rule の基本属性** と **通信のマッチング条件（Filter）** から構成される。

- Rule の基本属性は、通信方向、適用するネットワーク Profile、Rule の有効／無効、Action などを定義する。
- Filter は、通信のアドレス、Protocol／Port、Application、Service、Interface、Security などを条件として定義する。
- Profile 自体の既定動作（Default Inbound／Outbound Action）は、Rule とは別に Firewall Profile が持つ。

```mermaid
flowchart TB
    R[Firewall Rule]
    R --> B[Rule properties]
    R --> F[Filters]
    B --> EN[Enabled]
    B --> DIR[Direction<br/>Inbound / Outbound]
    B --> PRO[Profile<br/>Domain / Private / Public]
    B --> ACT[Action<br/>Allow / Block]
    F --> ADDR[Address Filter<br/>LocalAddress / RemoteAddress]
    F --> PORT[Port Filter<br/>Protocol / LocalPort / RemotePort / IcmpType]
    F --> APP[Application Filter<br/>Program / Package]
    F --> SVC[Service Filter<br/>Service]
    F --> IF[Interface Filter<br/>InterfaceAlias]
    F --> IFT[Interface Type Filter<br/>InterfaceType]
    F --> SEC[Security Filter<br/>Authentication / Encryption / User / Machine]
    FP[Firewall Profile settings] --> DEF[DefaultInboundAction / DefaultOutboundAction]
```

`Get-NetFirewallRule` で取得する Rule 本体には、アドレスや Port などの条件がすべて含まれるわけではない。これらは別の Filter オブジェクトとして取得する。NetSecurity では Rule と Filter の関連は 1 対 1 で管理される。

参照: [Get-NetFirewallRule](https://learn.microsoft.com/ja-jp/powershell/module/netsecurity/get-netfirewallrule?view=windowsserver2025-ps)

## 2. Rule 内の AND / OR

### 2.1 異なる条件どうしは AND

1つの Rule に指定した条件は、原則としてすべて満たす必要がある。Microsoft の `New-NetFirewallRule` の説明も、Rule のすべての criteria に一致したパケットに Action が適用されるとしている。

たとえば、次の条件を持つ Rule は、Direction、Profile、Address、Protocol／Port、Application、Service のすべてが一致した通信に適用される。

```text
Enabled
AND Direction = Inbound
AND Active Profile = Private
AND LocalAddress = 192.168.10.20
AND RemoteAddress ∈ 10.20.0.0/16
AND Protocol = TCP
AND LocalPort = 443
AND Program = C:\Apps\server.exe
AND Service = MyService
```

### 2.2 同じ条件に複数の候補がある場合は OR

同じ属性に複数の値を指定した場合は、そのうちのいずれかに一致すればよい。

例:

```json
{
  "LocalPort": ["443", "8443"],
  "RemoteAddress": ["10.20.1.10", "10.20.1.11"]
}
```

これは概念的には次の条件になる。

```text
(LocalPort = 443 OR LocalPort = 8443)
AND
(RemoteAddress = 10.20.1.10 OR RemoteAddress = 10.20.1.11)
```

したがって、Rule 全体では「異なる条件を AND で結び、同じ属性の複数候補を OR で結ぶ」と考えると読みやすい。

```mermaid
flowchart TB
    START[Packet / connection]
    START --> AND1[AND: Direction matches]
    AND1 --> AND2[AND: Active Profile is included]
    AND2 --> AND3[AND: Local address matches]
    AND3 --> OR1{Remote address}
    OR1 -->|10.20.1.10| AND4[AND: Protocol is TCP]
    OR1 -->|10.20.1.11| AND4
    AND4 --> OR2{Local port}
    OR2 -->|443| AND5[AND: Program matches]
    OR2 -->|8443| AND5
    AND5 --> AND6[AND: Service matches]
    AND6 --> MATCH[Rule matches]
```

未指定または `Any` の条件は、その項目で通信を絞り込まない。実際の値や既定値の扱いは、各 Filter のプロパティと Windows のコマンドレット仕様に従う。

参照: [New-NetFirewallRule](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule?view=windowsserver2025-ps)

## 3. Direction と Local / Remote は別の概念

`Direction` は、通信がこの PC に入ってくるか（Inbound）、この PC から出ていくか（Outbound）を表す。一方、`Local` と `Remote` は、Firewall を実行している PC と通信相手のどちら側かを表す。

- **Local**: Firewall を実行している PC 側
- **Remote**: 通信相手側

この意味は Inbound／Outbound で変わらない。変わるのは、通信の送信元・宛先としてどちらの側に当たるかである。

### Inbound（受信）

```mermaid
flowchart LR
    subgraph REMOTE[Remote side / 相手]
        RS[相手の送信元 IP・Port]
    end
    subgraph LOCAL[Local side / この PC]
        LF[Firewall]
        LD[この PC の宛先 IP・Port]
    end
    RS -->|Inbound| LF --> LD
```

| Filter | 意味 |
| --- | --- |
| `RemoteAddress` | 相手 PC の送信元 IP |
| `RemotePort` | 相手 PC の送信元 Port（クライアントの動的 Port など） |
| `LocalAddress` | この PC の宛先 IP |
| `LocalPort` | この PC の受信 Port（Web Server の 443 など） |

### Outbound（送信）

```mermaid
flowchart LR
    subgraph LOCAL[Local side / この PC]
        LS[この PC の送信元 IP・Port]
        LF[Firewall]
    end
    subgraph REMOTE[Remote side / 相手]
        RD[相手の宛先 IP・Port]
    end
    LS --> LF -->|Outbound| RD
```

| Filter | 意味 |
| --- | --- |
| `LocalAddress` | この PC の送信元 IP |
| `LocalPort` | この PC の送信元 Port（クライアントの動的 Port など） |
| `RemoteAddress` | 相手 PC の宛先 IP |
| `RemotePort` | 相手 PC の受信 Port（HTTPS の 443 など） |

同じ `LocalPort` でも、Inbound なら自 PC の受信 Port、Outbound なら自 PC の送信元 Port になる。`Local` が常に送信元、または常に宛先という意味ではない。

参照: [New-NetFirewallRule — LocalPort / RemotePort / LocalAddress / RemoteAddress](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule?view=windowsserver2025-ps)

## 4. Profile はどのように決まるか

Rule の `Profile` は、その Rule をどのネットワーク Profile で有効にするかを指定する。通信相手の種類や Inbound／Outbound から決まるものではない。

Windows はネットワーク接続ごとに Network Category を持つ。`Get-NetConnectionProfile` は、ネットワーク アダプターに関連付けられた接続 Profile を返し、その `NetworkCategory` は次のいずれかになる。

| NetworkCategory | Firewall Profile | 意味 |
| --- | --- | --- |
| `DomainAuthenticated` | Domain | ドメイン コントローラーを検出し、ドメイン認証されたネットワーク |
| `Private` | Private | 自宅や信頼できる職場ネットワークなど |
| `Public` | Public | 空港、ホテル、公衆 Wi-Fi など。未識別ネットワークの既定値 |

Domain はドメイン認証に基づいて自動判定され、`Set-NetConnectionProfile` で手動設定するものではない。Private／Public はネットワーク接続のカテゴリとして設定できる。

Rule の `Profile` が `Private` の場合、その通信に使われるネットワーク接続の Profile が Private のときに Rule の適用候補になる。`Profile` が複数指定されていれば、そのいずれかが対象となる。

注意: PC に複数のネットワーク アダプターがある場合、接続ごとに異なる Network Category が存在し得る。Profile を PC 全体で常に1つだけの状態として理解しないこと。

Profile と Interface 条件も別である。

- `Profile`: ネットワークの場所・カテゴリ（Domain / Private / Public）
- `InterfaceAlias`: どのネットワーク アダプターを通る通信か
- `InterfaceType`: 有線／無線／RemoteAccess など、インターフェースの種類

それぞれが指定されていれば、Rule の他の条件と合わせて評価される。

参照:

- [Windows Firewall overview — Firewall profiles](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/)
- [Get-NetConnectionProfile](https://learn.microsoft.com/en-us/powershell/module/netconnection/get-netconnectionprofile)
- [Set-NetConnectionProfile](https://learn.microsoft.com/en-us/powershell/module/netconnection/set-netconnectionprofile)
- [New-NetFirewallRule — Profile](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule?view=windowsserver2025-ps)

## 5. Application と Service

Application Filter と Service Filter は、異なる対象を識別する条件である。

| Filter | プロパティ | 識別対象 |
| --- | --- | --- |
| Application | `Program` | 実行ファイルの完全パス |
| Application | `Package` | パッケージ化された Windows アプリの Package SID |
| Rule 本体 | `PackageFamilyName` | パッケージ化アプリのファミリー名（capability 形式の絞り込み） |
| Rule 本体 | `Owner` | そのアカウントから来る／行く通信だけに一致させる所有者 SID |
| Security | `LocalUser` | 通信の主体（ユーザー、サービス、アプリコンテナ等の SID）の SDDL |
| Security | `RemoteUser` / `RemoteMachine` | 認証された相手ユーザー／コンピューターの SDDL |
| Security | `Authentication` / `Encryption` / `OverrideBlockRules` | IPsec 認証・暗号化の要求と Block 上書き |
| InterfaceType | `InterfaceType` | 有線／無線／RemoteAccess 等のインターフェース種別 |
| Service | `Service` | Windows Service の短いサービス名 |

`Program` は「どの実行ファイルか」、`Service` は「その通信をどの Windows Service として行っているか」を絞り込む。`svchost.exe` のように複数サービスをホストする実行ファイルでは、Service 条件を加えて特定サービスに限定できる。

両方が指定されている場合は、同じ通信が Program 条件と Service 条件の両方を満たす必要がある。Program だけを指定した場合は実行ファイルで、Service だけを指定した場合はサービス名で絞り込む。Service が指定されていない場合、Service 条件は特定サービスに限定しない。

```mermaid
flowchart TB
    T[通信] --> P{Program 条件}
    P -->|一致| S{Service 条件}
    P -->|不一致| NO[この Rule は不一致]
    S -->|一致| YES[Application / Service 条件に一致]
    S -->|不一致| NO
```

これは Filter 条件の概念図であり、Windows のアプリケーション識別やサービス識別の内部実装を表すものではない。Application identity は Windows Filtering Platform の Application Layer Enforcement（ALE）で扱われる。

`PackageFamilyName` と `Owner` は Filter ではなく Rule 本体のプロパティである。`Package`（Package SID）は Application Filter、`LocalUser` 等は Security Filter、`InterfaceType` は Interface Type Filter にある。PSNetRules はこれら全フィルタを列挙し、snapshot の全フィールドとして保持する。どれも照合条件であり、指定されていれば他の条件と AND で評価される。`LocalUser` の SDDL に含まれる主体はユーザー、サービス、アプリコンテナなどであり、その主体から来る／行くパケットだけが一致する。Firewall CSP では同じ考え方が `App/PackageFamilyName` と `LocalUserAuthorizedList`（アプリコンテナの認可ユーザーの SDDL）として現れる。

参照:

- [Get-NetFirewallApplicationFilter](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallapplicationfilter?view=windowsserver2025-ps)
- [Get-NetFirewallServiceFilter](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallservicefilter?view=windowsserver2025-ps)
- [Set-NetFirewallRule — Owner / Package / LocalUser](https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallrule?view=windowsserver2025-ps)
- [Firewall CSP — App/PackageFamilyName、LocalUserAuthorizedList](https://learn.microsoft.com/en-us/windows/client-management/mdm/Firewall-csp)
- [New-NetFirewallRule — Program / Package / Service](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule?view=windowsserver2025-ps)
- [Application Layer Enforcement (ALE)](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)

## 6. Rule が一致した後の Action と、既定動作

Rule の条件が一致すると、その Rule の `Action`（Allow / Block）が通信に対して適用される。ただし、複数の Rule が同じ通信に一致することがあるため、単純に「最初に一致した Rule が勝つ」という仕組みではない。

Microsoft が説明する主な優先順位は次のとおり。

1. 明示的な Allow Rule は、既定の Block より優先される。
2. 明示的な Block Rule は、競合する Allow Rule より優先される。
3. 明示的な Block が競合していない場合、より具体的な Rule が、より広い Rule より優先される。
4. Windows Firewall は、管理者が指定した重み付きの Rule 順序をサポートしない。

さらに `OverrideBlockRules` を使った認証済みバイパス Rule は例外で、別の IPsec Rule による認証を条件として、通常なら Block される通信を許可できる。

### すべての Rule に一致しない場合

新しい通信がどの有効な Rule にも一致しなければ、該当する Firewall Profile の既定動作に従う。

| Profile 設定 | Rule 不一致時の既定動作 |
| --- | --- |
| `DefaultInboundAction = Block` | Inbound を Block |
| `DefaultInboundAction = Allow` | Inbound を Allow |
| `DefaultOutboundAction = Allow` | Outbound を Allow |
| `DefaultOutboundAction = Block` | Outbound を Block |

Windows の標準的な既定値は **Inbound = Block、Outbound = Allow** である。ただし、実際の値はローカル設定や GPO などのポリシーによって変更され得るため、`Get-NetFirewallProfile` の値を確認する。

```mermaid
flowchart TD
    P[新しい通信] --> STATE{既存通信への応答か?}
    STATE -->|Yes| EST[ステートフルな通信追跡に従う]
    STATE -->|No| EVAL[有効な Rule を評価]
    EVAL --> MATCH{一致する Rule がある?}
    MATCH -->|Yes| PRECEDENCE[Rule 間の優先順位を評価]
    PRECEDENCE --> ACTION[Allow / Block を決定]
    MATCH -->|No| DIR{Direction}
    DIR -->|Inbound| IN[DefaultInboundAction]
    DIR -->|Outbound| OUT[DefaultOutboundAction]
    IN --> RESULT[最終結果]
    OUT --> RESULT
    EST --> RESULT
    ACTION --> RESULT
```

Windows Firewall はステートフルである。たとえば、内部 PC から開始した TCP 接続に対する応答パケットは、その接続状態に一致すれば、通常は新規の Inbound Allow Rule がなくても通過できる。したがって、単純な「各パケットを独立して Rule と照合する」モデルだけでは実際の挙動を説明しきれない。

参照:

- [Windows Firewall overview — default behavior](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/)
- [Windows Firewall Rules — rule precedence](https://learn.microsoft.com/ja-jp/windows/security/operating-system-security/network-security/windows-firewall/rules)
- [Set-NetFirewallProfile — DefaultInboundAction / DefaultOutboundAction](https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile?view=windowsserver2025-ps)
- [New-NetFirewallRule — OverrideBlockRules](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule?view=windowsserver2025-ps)
- [Application Layer Enforcement (ALE) — stateful filtering](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)

## 7. パッケージ化アプリのルールの形式

パッケージ化アプリ（MSIX／Appx）向けのルールには、見た目の異なる形式が混在する。PSNetRules はこれらを名前とフィルタの形で分類するが、形式が違うルールどうしを同一・重複とはみなさない。

### capability 形式

Name が `-In-Allow-AllCapabilities`、`-Out-Allow-AllCapabilities`、`-In-Allow-ServerCapability`、`-Out-Allow-ServerCapability` のいずれかで終わるルールである。Name の先頭部分は通常、発行者サフィックス付きのパッケージファミリー名に Owner の SID が続いた形をしているが、Name は識別子であり、照合条件ではない。

この形式では Application Filter の `Package` は null、`Program` は `Any` であることが多いが、全プログラム・全パッケージ許可ではない。パッケージの絞り込みは Rule 本体の `PackageFamilyName` プロパティに入っており、そのファミリーのパッケージ化アプリの通信に適用される。PSNetRules は capture 時にクラス判定を先取りせず、このプロパティを `packageFamilyName` としてそのまま記録する（Name から切り出さない）。あわせて Group のリソース参照から取り出したパッケージ名を `groupPackageName` として別に記録し、どちらを使うかは分類ポリシーのクラス定義（`identity`・`garbage` と述語条件）で決める。

発行者サフィックスのない値もこの形式に現れる。たとえば `windows_ie_ac_001-Out-Allow-AllCapabilities` の `PackageFamilyName` は `windows_ie_ac_001` であり、通常のパッケージファミリー名ではなく IE のアプリコンテナ名である。Description には「Created by IE」とある。パッケージ一覧に存在しないのは当然で、パッケージが削除された残骸とは限らない。名前だけ capability 形式で `PackageFamilyName` が空のルールは、デフォルトの capability クラス定義には当たらず、他のクラス定義にも当たらなければ全体一致の residual 定義に落ちて通常の報告対象になる。

AppContainer Mappings（`HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings`）の Moniker も判断材料になる。Moniker は通常パッケージファミリー名であり、DisplayName を持つ場合がある。パッケージが未インストールで Moniker もなければゴミである確度が高く、Moniker が残っていてもアプリが生きている証明にはならない（IE のアプリコンテナ名のように、実体がなくてもマッピングだけ残る場合がある）。HKCU なので取得できるのは capture ユーザーのマッピングだけであり、別管理者アカウントで capture するとその管理者のマッピングになる。

### GUID+Package 形式

Name が GUID で、Application Filter の `Package` にパッケージ SID（`S-1-15-2-...`）が入るルールである。こちらは照合条件が Package SID として明示されており、通信元プロセスがそのパッケージに属していれば一致する。この形式では Rule 本体の `PackageFamilyName` は空であり、Group がリソース参照形式（`@{パッケージ名_バージョン_...?ms-resource://...}`）の場合はそこからパッケージ名を取り出せる。PSNetRules はこれを `groupPackageName` として `packageFamilyName` とは別に記録する。

capability 形式と GUID+Package 形式は、同じパッケージ・同じ方向でも定義が異なる別ルールとして扱う。前者は `PackageFamilyName`、後者は Package SID で絞り込むため、許可範囲が同じであるとはみなさず、重複の根拠にはしない。

### Owner

Rule の `Owner` は照合条件である。公式の説明では、ネットワーク通信を要する Windows Store アプリがネットワーク分離ルールを作り、インストールしたユーザーが Owner になる。そのアカウントから来る／行くことが認証されたパケットだけがルールに一致する。代表的な値は次のとおり。

| Owner | 意味 |
| --- | --- |
| `S-1-5-18` | SYSTEM |
| `S-1-5-21-...` | ユーザーアカウント |
| `S-1-12-1-...` | ユーザーアカウント（Entra ID 系） |

同じ対象でも Owner が違えば、適用されるアカウントの範囲が違うため、別ルールとして存在し得る。PSNetRules のテンプレートキーは Owner を SID 値ではなく区分（SYSTEM／ユーザー／null）で入れる。したがって Owner 区分が違えば別テンプレートになるが、異なるユーザー SID どうしは同じ「ユーザー」区分に畳まれる。テンプレート同一性は照合条件の完全一致より粗い。

参照: [Set-NetFirewallRule — Owner](https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallrule?view=windowsserver2025-ps)

## 8. PolicyStore と由来

Rule は PolicyStore ごとに列挙できる。PSNetRules に関係するのは次のストアである。

- `PersistentStore`: ローカルの永続 Rule 設定。宣言照合と分類の対象。
- `SystemDefaults`: Windows 既定 Rule の基準線。同名ルールとの逸脱比較に使う。
- `ActiveStore`: GPO などを含む、有効なポリシーの統合結果。

ActiveStore のルールには由来を示す `PolicyStoreSourceType` が付く。代表的な値は `Local`、`Dynamic`、`GPO`、`MDM` である。`Dynamic` は実行時に動的に生成されるルールで、インターネット接続の共有（ICS）のルールがこれに当たる。ICS ルールは GUID 名で再作成されるため、Name では同一性を追えない。

## 9. プロファイルの設定値と実効値

プロファイルは PersistentStore の設定値と、ActiveStore の実効値の両方を取得できる。設定値が `NotConfigured`（未設定）の項目は、実効値では既定値に解決される。たとえば `DefaultInboundAction` が未設定なら実効値は `Block`、`DefaultOutboundAction` が未設定なら実効値は `Allow` になる。設定値と実効値の差は、未設定項目の解決結果である場合が多く、それ自体は異常ではない。GPO 等による上書きがある場合は、設定値と実効値が既定値の解決では説明できない形で異なる。

プロファイルの SystemDefaults 側の基準値は取得できない。`Get-NetFirewallProfile -PolicyStore SystemDefaults` は「この要求はサポートされていません」というエラーになる。そのため、プロファイルは既定値との差分管理ではなく、全項目の宣言照合で扱う。

## 10. PSNetRules の管理対象との関係

PSNetRules は OS へ副作用のあることをせず、capture で取得した snapshot と宣言ファイル（`declarations.json`）を照合して report を出す。OS 上の変更は、提示されたコマンド文字列をユーザーが手動で実行する。

- ルールのクラス（デフォルトでは inbox、capability、guid-package、guid-program、hns、residual）と異常判定、テンプレートキーの対象（`identity`）、ゴミ検出の確認と削除候補かどうか（`garbage`）、件数差分の対象（`summary`）は分類ポリシーのクラス定義（`classDefinitions`）で決め、処分（`ignore` / `deviation` / `report`）はクラス定義のデフォルト処分を処分上書き（`dispositionOverrides`）が上書きする形で決める。クラス名自体に後段の挙動は結び付いていない。デフォルトの定義は同梱の `src/default-policies.json` が正本であり、最後に全体一致の residual 定義がある。全体一致定義がなければ検証エラーとし、分類できないルールは実行時エラーとする。
- inbox 系は SystemDefaults との逸脱だけを宣言する差分管理とする。
- プロファイル、NRPT、Dynamic Keyword は全項目の宣言集合管理とし、宣言照合は PersistentStore に対して行う。ActiveStore との差は report の要約表示に出す。
- GPO / MDM / Dynamic 由来ルールは見えているが管理せず、削除候補にもしない。
- 重複とみなすのは、実際のパケットに影響する条件が完全一致する場合だけとする。Name の違いは重複を妨げないが、Owner は照合条件なので、Owner が違えば条件が違い重複ではない。テンプレートキーは Owner 区分までしか見ないため、同一テンプレートは完全一致の証明ではない。

詳細は `docs/spec.md` と `docs/report-and-declare-formats.md` を参照。

## 11. 要点

- Rule の異なる条件は原則 AND、同じ属性の複数候補は OR として読む。
- Direction と Local / Remote は別概念。Local は常に Firewall を実行する PC 側。
- Profile はネットワーク接続のカテゴリに対応し、Rule の適用対象を決める。
- Application は実行ファイル／パッケージ、Service は Windows Service を識別する。両方を指定すれば両方の条件が必要。
- Rule 間は先勝ちではない。明示 Block、Rule の具体性、認証済みバイパスなどの優先順位がある。
- どの Rule にも一致しない新しい通信は、Profile の DefaultInboundAction / DefaultOutboundAction に従う。標準的な既定値は Inbound Block、Outbound Allow。
- 既存接続への応答はステートフルな通信追跡の対象であり、新しい通信と同じようには扱わない。
- capability 形式の絞り込みは Rule 本体の `PackageFamilyName` にあり、Name 中のファミリー名は照合条件ではない。GUID+Package 形式は Package SID で絞り込むため、両形式を重複とはみなさない。
- Owner は照合条件であり、そのアカウントから来る／行くパケットだけが一致する。テンプレートキーには Owner 区分（SYSTEM／ユーザー／null）で入る。
