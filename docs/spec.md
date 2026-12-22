# PSNetRules 仕様

## 1. 目的と原則

目的は次の2つである。

- 意図しない通信許可の検出
- 棚卸しの手間削減（関係ないルールを気にしなくてよいこと）

判定基準は「意図した変更がない日に報告がほぼ空になること」とする。

原則:

- OSやOSに近いアプリがルールを書き換え続けることを前提とし、ルールのコピーではなく意図を宣言する。
- PSNetRules 自体は OS に対して副作用のある操作をしない。書くのは自分のファイル（設定・記録・バックアップ出力）だけである。OS 上の変更はコマンド文字列として提示し、実行はユーザーが管理者コンソールで手動で行う。
- capture は管理者コンソールで行う。一般ユーザー端末から UAC で実行できるようにはしない。
- PowerShell 5.1 前提をやめ、pwsh 前提とする。
- desired はこのマシン専用の記録でよい。可搬性は要求しない。

## 2. ルールの分類

capture した Firewall ルールは、分類ポリシー（3節）の述語によってクラスに分類する。デフォルトのクラス定義の正本は同梱の `src/default-policies.json` であり、下表はその要約である。下表の ID・クラス・マッチ条件・処分・`baseline`・`identity`・`garbage`・`summary` と、3.2節の異常表のクラス・異常名・マッチ条件、10節の garbage 表の ID・`deletion`・`checks` が、デフォルトポリシーと一致することはテストで固定する。

| ID | クラス | 述語 | マッチ条件（`match`） | 処分 | `baseline` | `identity` | `garbage` | `summary` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| inbox | inbox | SystemDefaults に同名ルールが存在する | `{"inSystemDefaults": true}` | deviation | systemDefaults | `{"target": "name"}` | `{"deletion": "reportOnly", "checks": ["deviation", "serviceExists"]}` | `{"countDelta": false}` |
| capability | capability | Name が `-In-Allow-AllCapabilities` / `-Out-Allow-AllCapabilities` / `-In-Allow-ServerCapability` / `-Out-Allow-ServerCapability` で終わり、かつ `PackageFamilyName` が入っている | `{"nameRegex": "-(In\|Out)-Allow-(AllCapabilities\|ServerCapability)$", "hasPackageFamilyName": true}` | ignore | （なし） | `{"target": "packageFamilyName"}` | `{"deletion": "candidate", "checks": ["duplicate", "packageFamilyInstalled", "groupVersionMatchesInstalled", "ownerExists"]}` | `{"countDelta": true}` |
| guid-package | guid-package | Name が GUID 形式で、Package SID がある | `{"nameRegex": "^\\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\}$", "hasPackage": true}` | ignore | （なし） | `{"target": "groupPackageName"}` | `{"deletion": "candidate", "checks": ["duplicate", "groupPackageInstalled"]}` | `{"countDelta": false}` |
| guid-program | guid-program | Name が GUID 形式で、Program が絶対パス | `{"nameRegex": "^\\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\}$", "programRegex": "^[A-Za-z]:\\\\"}` | report | （なし） | `{"target": "program"}` | `{"deletion": "candidate", "checks": ["duplicate", "programExists"]}` | `{"countDelta": false}` |
| hns | hns | Name が `HNS Container Networking` で始まる | `{"nameRegex": "^HNS Container Networking"}` | ignore | （なし） | `{"target": "name"}` | `{"deletion": "candidate", "checks": ["duplicate", "interfaceExists", "hnsNetworkExists"]}` | `{"countDelta": false}` |
| residual | residual | 上記のいずれにも当たらない全体一致（例: ベンダー製ツールのルール） | `{}` | report | （なし） | `{"target": "displayName", "fallback": "name"}` | `{"deletion": "candidate", "checks": ["duplicate", "programExists"]}` | `{"countDelta": false}` |

- これは生成元の証明ではなく、述語による切り分けである。将来 OS が新形式を出したら、全体一致の residual 定義に落ちる。
- capability クラスは名前の形式と `PackageFamilyName` の両方が要る。片方だけのルール（名前だけ capability 形式で `PackageFamilyName` が空、または `PackageFamilyName` だけあって名前が違うもの）は capability クラスではなく、他の述語に当たらなければ residual になる。異常としてではなく、通常のルールとして報告対象になる。
- capture はクラス判定を先取りせず、パッケージ名を2つに分けて両方記録する。`packageFamilyName` は Rule 本体の `PackageFamilyName` プロパティそのものであり、Name の先頭部分から切り出さない。Name は識別子であり照合条件ではない。`PackageFamilyName` が空または null の場合は `packageFamilyName` も空とし、Name から補わない。`groupPackageName` は Group のリソース参照（`@{パッケージ名_バージョン_...?ms-resource://...}` 形式）から取り出したパッケージ名であり、リソース参照でなければ空である。どちらを identity・述語・ゴミ検出に使うかは、クラス定義の `identity`・`garbage` と述語条件で決める。
- residual クラスは無視しない。guid-program 系もデフォルトでは無視しない。

## 3. 分類ポリシー

分類・異常判定・処分・テンプレートキー（identity）の対象選択・ゴミ検出（garbage）信号の適用条件・report 要約の件数差分の対象は、設定データ（ポリシー）で決め、実装にクラス名やパターンを埋め込まない。エンジンが持つのは処分・identity 対象・garbage 確認プリミティブ等の語彙と意味論だけであり、どのルールにどれを当てるかはデータで決める。

- ポリシーは2つの順序付きリストからなる。`classDefinitions`（クラス定義）の各項目は `id`・`class`・`match`（マッチ条件）・`disposition`（デフォルト処分）・`anomalies`（任意）・`baseline`（任意）・`identity`（任意）・`garbage`（任意）・`summary`（任意）を持ち、`dispositionOverrides`（処分上書き）の各項目は `id`・`match`・`disposition`・`baseline`（任意）だけを持つ。処分上書きに `class`・`anomalies`・`identity`・`garbage`・`summary` は書けない。`identity` は `target`（必須）と `fallback`（任意）を持ち、対象の語彙は `name`・`displayName`・`program`・`packageFamilyName`・`groupPackageName` である。`garbage` は `deletion`（必須、`candidate` は削除候補、`reportOnly` は報告のみで削除コマンドを出さない）と `checks`（必須、適用する確認プリミティブの配列。語彙は10節）を持つ。`summary` は `countDelta`（必須、真偽値）を持ち、真のクラスの件数増減を report 要約に出す。3つとも省略した場合は汎用デフォルト（`identity` は `name` 対象、`garbage` は `candidate` で確認なし、`summary` は件数差分なし）とする。
- 評価は2段階である。第1段階ではクラス定義を順に評価し、最初に当たった項目でクラス・異常判定・`identity`・`garbage`・`summary`・デフォルト処分を決める。第2段階では処分上書きを順に評価し、最初に当たった項目があればその処分でデフォルト処分を上書きする。処分上書きはクラスと `identity`・`garbage`・`summary` を変えないので、処分の上書きで identity（テンプレートキー）は変わらない。デフォルトポリシーの最後には全体に当たるクラス定義（`residual`、`match` 空、処分 `report`）を置く。全体一致のクラス定義（`match` が空の項目）が1つもないポリシーは検証エラーとし、それでも分類できないルールが出た場合は実行時にエラーで落とす。全体一致定義を無効化・変更する場合は、代わりの全体一致定義を用意しなければならない。処分上書きの `disposition` が `deviation` で `baseline` がない場合は、クラス定義の `baseline` を引き継ぐ。
- ユーザーポリシーとデフォルトポリシーの優先順位は、リストごとに決まる。各リストでユーザーの項目を先に、デフォルトの項目を後に評価する。同じ ID のユーザー項目は、同じリストのデフォルト項目全体を置き換える。デフォルト項目は `disabledDefaultIds` で ID を指定して無効化できる。
- マッチ条件はフィールド単位の AND とする。対象は Name・Group・Owner・Program・DisplayName・PackageFamilyName・GroupPackageName・LocalPort の正規表現（`nameRegex`・`packageFamilyNameRegex`・`groupPackageNameRegex` 等）、Package・PackageFamilyName・GroupPackageName の有無（`hasPackage`・`hasPackageFamilyName`・`hasGroupPackageName`）、SystemDefaults 所属、Enabled の真偽、Direction・Action・Protocol・Profile・LocalPort・InterfaceAlias・Service の等値である。`not` キーにマッチ条件を入れ子にすると、その否定になる。クラスはポリシー評価の出力なので、ポリシーのマッチ条件には使えない（検証エラー）。capture 済みルールの絞り込み（search・backup・garbage の `-Match`）では `class` の等値が使える。
- 処分の語彙は `ignore` / `deviation` / `report` の3つとし、その意味論だけをエンジンに持つ。どのルールにどのクラス・処分・異常判定・identity 対象・garbage 確認・件数差分を当てるかはデータで決める。`ignore` は要約表示にとどめ、`deviation` は基準線ルールとの差を逸脱として報告し、`report` は無視せず、11節の要確認条件に当たれば要確認として報告する。
- デフォルトポリシーは同梱の設定ファイル `src/default-policies.json` として配り、デフォルトのクラス定義・異常定義・identity・garbage・summary の正本とする。デフォルトの処分上書きは空である。capability・guid-package・hns を `ignore` とするのはデフォルトのクラス定義であり、コードではない。
- inbox のデフォルトは `deviation` 処分で、基準線は SystemDefaults とする。
- 基準線ルールとは、SystemDefaults に格納されている、Windows 標準のファイアウォールルールの既定値である。PersistentStore の同名ルールと比較し、差を逸脱として報告する。基準線ルールが存在するルールは、SystemDefaults に同名ルールがあるルール（`inSystemDefaults` が真のルール）だけである。

```json
{
  "classDefinitions": [
    { "id": "inbox",
      "class": "inbox",
      "match": { "inSystemDefaults": true },
      "disposition": "deviation",
      "baseline": "systemDefaults",
      "identity": { "target": "name" },
      "garbage": { "deletion": "reportOnly",
        "checks": ["deviation", "serviceExists"] },
      "summary": { "countDelta": false } }
  ],
  "dispositionOverrides": [
    { "id": "report-capability",
      "match": { "nameRegex": "-Out-Allow-AllCapabilities$" },
      "disposition": "report" }
  ],
  "disabledDefaultIds": []
}
```

- `deviation` 処分の意味論は「基準線ルール（SystemDefaults の同名ルール）と比較し、宣言された上書き以外の差を逸脱として報告する」ことであり、inbox 専用コードにはしない。基準線プロバイダは systemDefaults のみ実装し、未対応の baseline 指定は検証エラーとする。`baseline` のない `deviation` 処分は検証エラーとする。クラス定義では `baseline` が必須であり、処分上書きでは `baseline` を省略した場合にクラス定義の `baseline` を引き継ぐが、引き継ぎ先のクラス定義にも `baseline` がなければ検証エラーとする。`baseline` が定義されていても、基準線ルール（SystemDefaults の同名ルール）がないルールに `deviation` 処分が当たった場合は、例外にはせず、逸脱として要確認に報告する（`deviation-baseline-missing`）。比較対象がないこと自体が逸脱であり、capture はそのルールの `deviation.BaselineEnabled` を null として記録する。
- 逸脱比較ではストアメタデータ（PolicyStoreSource / PolicyStoreSourceType 等のストア・CIM 由来プロパティ）を除外する。これらはルールの内容ではなく列挙元のストアを表すため、PersistentStore 側と SystemDefaults 基準線で必ず異なる。

### 3.1 ポリシーの安全性と説明可能性

- 検証時に正規表現をコンパイルし、無効な正規表現はエラー位置を示す。未知のトップレベルキー（旧形式の `policies` を含む）、未知の項目キー（処分上書きへの `class`・`anomalies`・`identity`・`garbage`・`summary`、および `identity`・`garbage`・`summary` 内の未知キーを含む）、必須項目の欠落（クラス定義の `id`・`class`・`match`・`disposition`、処分上書きの `id`・`match`・`disposition`、異常判定の `name`・`match`。例外にはせず検証エラーとする）、未知の述語フィールド名、2リストを通して重複したポリシー ID、クラス定義の空の `class`、重複・空の異常名、ポリシーのマッチ条件への `class` 使用、`baseline` のない `deviation` 処分（処分上書きで引き継ぎ先のクラス定義にも `baseline` がない場合を含む）、未知の `identity` 対象・`fallback`、未知の `garbage` の `deletion`・`checks`、`summary` の `countDelta` が真偽値でないこと、全体一致（`match` 空）のクラス定義がないことは検証エラーとする。
- 到達不能な項目（同じリストの前の項目に常に先を越されるもの）は警告する。2つのリストは決めるものが違うので、リストをまたいで到達不能とはしない。検出は、条件の部分集合（各条件の完全一致による包含）と真偽フィールドの両値による被覆までとし、証明できないものは警告しない。正規表現の包含（全体にマッチする正規表現やリテラル包含を含む）は近似判定をせず、到達不能とはしない。
- 正規表現マッチにはタイムアウトを付け、壊滅的バックトラッキングで固まらないようにする。
- あるルールについて、どのポリシーに当たり、各条件がどう判定され、どの処分になり、異常チェックで何が引っかかったかを説明できること（explain 相当）。
- ポリシー変更の dry-run として、最新 capture に適用した場合に処分、クラス、または PolicyId が変わるルールの一覧を事前に表示できること。

### 3.2 ignore 対象の異常検出

`ignore` は「通常報告から外す」ことであって「見ない」ことではない。
名前のパターンは誰でも名乗れるため、ignore 対象クラスでも、そのクラスらしくない属性は異常として報告する。異常判定はクラスを決めたクラス定義の `anomalies`（名前とマッチ条件の組）で表し、実装に埋め込まない。デフォルトの異常定義は次のとおりで、正本は `src/default-policies.json` である。

| クラス | 異常 | 条件 | マッチ条件（`match`） |
| --- | --- | --- | --- |
| capability | `absolute-program` | Program に絶対パスがある | `{"programRegex": "^[A-Za-z]:\\\\"}` |
| capability | `block-action` | Action が Block である | `{"action": "Block"}` |
| capability | `specific-port` | LocalPort が特定ポートである | `{"localPortRegex": "^(?!Any$).+$"}` |
| capability | `unexpected-owner` | Owner が SYSTEM（S-1-5-18）でもユーザー SID（S-1-5-21-…、S-1-12-1-…）でもない | `{"not": {"ownerRegex": "^(S-1-5-18\|S-1-5-21-(\\d+-){3}\\d+\|S-1-12-1-(\\d+-)+\\d+)$"}}` |
| guid-package | `program-not-any` | Program が Any でない | `{"not": {"programRegex": "^Any$"}}` |
| hns | `no-interface` | InterfaceAlias・Program・Service のいずれでも絞られていない | `{"interfaceAlias": "Any", "programRegex": "^Any$", "service": "Any"}` |

## 4. identity（テンプレートキー）

ルールの同一性は Name ではなくテンプレートキーで判断する。
テンプレートキーは、クラス、Direction、Action、Protocol、ポート、RemoteAddress の範囲区分、Profile 集合、Owner 区分、対象の正規化形から構成する。
対象はクラス定義の `identity.target` で決める（クラス名では決めない）。デフォルトでは guid-program は Program パス、capability は `packageFamilyName`、guid-package は `groupPackageName`、residual は DisplayName、inbox と hns は Name である。対象が空で `identity.fallback` があれば、そのフィールドに落とす。

- パス正規化は、純粋なバージョン番号だけのセグメント（例: `158.0.4370.61`）と、WindowsApps のパッケージフルネーム部分だけを `*` に置換する。それ以外は触らない。`Office16` のような数字混じりのセグメントは置換しない。
- 大文字小文字は同一視する。環境変数は展開形に寄せる。
- DisplayName・Group・Description は、クラス定義の `identity` が対象に指定した場合を除き identity に入れない。デフォルトの residual 定義は、Program も Package もなく他に安定した識別子がないため、対象に DisplayName の正規化形（前後空白除去・小文字化）を使い、空の場合は Name に落とす（`fallback`）。
- Owner は照合条件である（そのアカウントから来る／行くパケットだけが一致する）。テンプレートキーには SID 値ではなく区分（SYSTEM／ユーザー／null）で入れる。同じ対象でも Owner 区分が違えば別テンプレートとする。異なるユーザー SID どうしは同じ「ユーザー」区分に畳まれるため、テンプレート同一性は照合条件の完全一致より粗い。
- RemoteAddress は範囲区分でテンプレートキーに入れる。キーワード（Any、LocalSubnet、DNS、DHCP、WINS、DefaultGateway、PlayToDevice）はその名前を区分とし、それ以外の具体的なアドレス・範囲はすべて「特定アドレス」として一括する。複数値では各値の区分を重複なく並べる。具体的なアドレスは属性として記録に残す。
- Enabled は identity ではなく属性とする。無効化は同一ルールの状態変化として扱う。
- 同一テンプレートに複数インスタンスがあれば、それ自体を重複として報告する。例: EdgeWebView の mDNS ルール8件は「テンプレート1件、インスタンス8件、うち旧バージョン7件」と表現する。

## 5. 宣言（desired）

ユーザーが書く宣言は意図だけを表し、ルールのコピーは置かない。宣言は種別付きの形とし、宣言ファイルの節（`deviations` / `accepted` / `profiles` / `nrpt` / `dynamicKeywords`）に置く。

- inbox 系の逸脱宣言は、ポリシー ID・名前・上書き値だけを持つ。

```json
{ "kind": "deviation", "policy": "inbox", "name": "RemoteDesktop-UserMode-In-TCP", "enabled": true }
```

- 受容宣言（accepted）は、テンプレートキーと信号（`signal`）の組で、どのテンプレートのどの信号を受け入れたかを表す。`signal` は必須であり、identity はテンプレートキーと `signal` の組である。同じテンプレートでも信号が違えば別宣言として共存でき、同じ組の重複だけを検証エラーとする。signal がない宣言と、語彙にない signal は検証エラーとする。

```json
{ "kind": "accepted", "templateKey": "residual|Inbound|Allow|TCP|12345|Any|Any|none|example service", "signal": "any-program-specific-port-inbound-allow" }
```

- accepted の signal 語彙は、report の `inbound-allow`、`any-program-specific-port-inbound-allow` と、garbage の `service-missing`、`program-missing`、`package-missing`、`package-version-old`、`package-family-missing`、`package-family-unknown-origin`、`group-version-mismatch`、`owner-missing`、`interface-missing`、`hns-network-missing`、`exact-duplicate`、`superseded-version` である。`baseline-deviation` は accepted の語彙に入れず、逸脱宣言で受け入れる。
- report では、Program=Any で特定ポートの有効な Inbound Allow を、初出かどうかを問わず Kind `any-program-specific-port-inbound-allow` とし、それ以外の初出の有効な Inbound Allow を Kind `inbound-allow` とする。初出かどうかは Detail に書く。強い側の `any-program-specific-port-inbound-allow` を受け入れれば `inbound-allow` も覆い、逆は覆わない。accepted 済みの信号は report と garbage のどちらにも出さず、`backup -Garbage` の対象からも外す。

- プロファイル・NRPT・Dynamic Keyword の宣言は全項目を持つ（6節）。宣言に書かれた項目だけを照合するので、一部だけ書くこともできる。
- 宣言先が消えた宣言は報告するが、除去は実装しない。宣言の削除はユーザー自身が行う。
- 未知の項目を含む宣言、identity のない宣言、同じ identity の重複宣言は検証エラーとする。

## 6. プロファイル・NRPT・Dynamic Keyword

いずれも宣言集合管理とする。宣言したものが宣言どおり存在することを確認し、未宣言のものは報告する。未宣言のものを削除対象にはしない。

- プロファイル: 全17項目（Enabled、DefaultInboundAction、DefaultOutboundAction、AllowInboundRules、AllowLocalFirewallRules、AllowLocalIPsecRules、AllowUserApps、AllowUserPorts、AllowUnicastResponseToMulticast、NotifyOnListen、EnableStealthModeForIPsec、LogFileName、LogMaxSizeKilobytes、LogAllowed、LogBlocked、LogIgnored、DisabledInterfaceAliases）を capture する。SystemDefaults 側の基準値は取得できない（`Get-NetFirewallProfile -PolicyStore SystemDefaults` は「この要求はサポートされていません」）ため、差分管理（deviation 処分）はできない。宣言照合は PersistentStore に対して行う。ActiveStore のプロファイルも capture し、PersistentStore との差（GPO 等による上書き）は report の要約表示に出す。要確認にはしない。要約ではプロファイルごとに、差のある項目を複数行で出し、項目名の下に PersistentStore（設定値）と ActiveStore（実効値）を対比する。設定値の `NotConfigured` は未設定であり、実効値では既定値に解決されることを併記し、空値は「（空）」と表示する（末尾の空白で終わらせない）。JSON の `Summary.profileActiveDiff` はプロファイルごとの `Name` と、差のある項目ごとの `Field`・`Persistent`・`Active`（生の値）を持つ配列とする。identity はプロファイル名（Domain / Private / Public）。未宣言・宣言との不一致・宣言先の不在は要確認とする。
- NRPT: 全16項目（Namespace、IPsecTrustAuthority、DANameServers、DAEnable、DAIPsecEncryptionType、DAIPsecRequired、DAProxyServerName、DAProxyType、NameServers、NameEncoding、DnsSecEnable、DnsSecIPsecEncryptionType、DnsSecIPsecRequired、DnsSecValidationRequired、DisplayName、Comment）を capture する。identity は正規化した namespace 集合（前後空白除去・小文字化・ソート）で、GUID の id は identity に入れない。同じ集合のルールが複数あれば重複として報告する。未宣言は要確認とし、宣言ファイルへそのまま貼れる全項目の JSON スニペットを添える。
- Dynamic Keyword: 全項目（Keyword、Addresses、AutoResolve）を capture する。identity は keyword（小文字化）。未宣言は要約表示とし、スニペットを添える。宣言との不一致と宣言先の不在は要確認とする。
- 宣言と実態が違う場合は、実態を宣言に合わせるコマンド文字列（`Set-NetFirewallProfile`、`Set-DnsClientNrptRule`、`Add-DnsClientNrptRule`、`New-NetFirewallDynamicKeywordAddress` 等）を添える。実行はユーザーが手動で行う。
- 項目の比較では、配列の順序と大文字小文字を区別しない。null は項目の型に応じた空の値（空文字列・空配列・false・0）に寄せる。

- GPO / MDM / Dynamic 由来ルールは「見えていない」のではなく「見えているが管理しない」。capture 時に ActiveStore を軽く列挙し（Name・DisplayName・Group・Direction・Action・Enabled・PolicyStoreSourceType、フィルタは取らない）、由来が Local でないルールを snapshot と記録に残す。由来表示は PolicyStoreSourceType の値をそのまま出し、MDM 由来は「MDM」と表示する。未知の値もそのまま表示し、エラーにはしない。管理対象にも削除候補（garbage）にもしない。
- report の要約に管理対象外ストア由来の件数を常に1行出す（0件なら「なし」）。前回 capture から増えた分、特に新規の Inbound Allow は要確認に上げ、減った分は要約表示とする。変化検出の単位は Name ではなく「由来（PolicyStoreSourceType）＋Group＋DisplayName＋Direction」とする。同じ DisplayName でも Group が違えば別の変化として要確認に上げる。Dynamic 由来の ICS ルールは GUID 名で再作成されるため、Name 単位では同じルールを新規と報告し続ける。GUID が変わっても同じ集合なら黙り、新しい DisplayName の Inbound Allow が現れたときだけ要確認に上げる。GPO/MDM 由来にも同じ単位を適用する。これはデフォルト挙動とし、ユーザー設定にはしない。前回記録にこの単位の情報がない場合（初回 capture、旧形式の記録のみ）は初回として扱い、何も要確認に上げない。

## 7. capture とフルチェック

- capture は管理者コンソールで実行する。管理者権限が要る列挙はフィルター（`Get-NetFirewallPortFilter` 等）と `Get-AppxPackage -AllUsers` で、ルール本体（PersistentStore / SystemDefaults / ActiveStore）、プロファイル、NRPT、Dynamic Keyword は一般ユーザーでも読める。AppContainer Mappings は `HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings` の Moniker と DisplayName を capture し、snapshot に capture ユーザー名とともに残す。HKCU なので、取得できるのは capture を実行したユーザーのマッピングだけである。同一ユーザーの管理者コンソール（昇格）ではそのユーザーの HKCU が読めるが、別管理者アカウントで実行すると、その管理者のマッピングになり、ルールの Owner のマッピングとは限らない。
- 通常チェックの範囲は、名前・Enabled・宣言済み逸脱の実現確認までとする。
- フルチェックは、フィルター比較を含む全フィールド比較を行う。Enabled 以外の逸脱も検出できるようにする。
- フルチェックは次の OR 条件で実施する。
  - 前回成功したフルチェックから設定日数（デフォルト30日、変更可）が経過した
  - OS ビルドが変わった
  - ポリシーや deviation 宣言が変わった
  - 手動で指定された（`-Full` 相当）
  - 通常チェックで未宣言の Enabled 逸脱を見つけた（即時格上げ）
- 最終フルチェック日時・OS ビルド・基準線ハッシュは記録から導出する。
- 列挙中の OS 側変更による混在は完全には検出できない。完全性検証として、ルール名の重複、フィルタ件数とルール件数の不一致、ルールに対応するフィルタの欠落があれば capture を例外で失敗させ、snapshot を書かない。混在はあり得る前提とし、次回 capture で自己修復する。
- capture はクラス判定を先取りしない。ルール記録には `packageFamilyName`（Rule 本体の `PackageFamilyName` プロパティ）と `groupPackageName`（Group のリソース参照から取り出したパッケージ名）の両方と、その有無（`hasPackageFamilyName`・`hasGroupPackageName`）を記録し、ポリシー評価後にクラス・処分と、クラス定義の `identity`・`garbage`・`summary` を snapshot のルール記録に保存する。snapshot には `summary.countDelta` が真のクラス名一覧（`summaryClasses`）も保存し、report・garbage は snapshot だけで判定できるようにする。分類できないルール（全体一致定義がない）が出た場合は capture をエラーで落とし、snapshot を書かない。
- snapshot は最新 capture の内容で上書きし、全フィールドを保持する。全フィールドにはルール本体と全フィルタ（Address・Port・Application・Service・Interface・InterfaceType・Security）のプロパティを含み、Security Filter の `LocalUser`・`RemoteUser`・`RemoteMachine`・`Authentication`・`Encryption`・`OverrideBlockRules` と Interface Type Filter の `InterfaceType` も含む。これらは逸脱比較・完全重複判定・backup の対象になる。report・garbage・explain・search・backup は capture 後に snapshot だけを見て動くため、全フィールドが必要である。backup は削除前に全情報を残す用途でもある。

## 8. 記録（records）

状態ではなく記録を持つ。記録は append-only の JSONL とし、capture のたびに日時・OS ビルド・テンプレートキー・クラス・件数・ハッシュ等を追記する。
first-seen / last-seen、出現・消失は記録から導出する。

- レコードごとにスキーマバージョンを持ち、未知のフィールドと未知のレコード種別は読み飛ばす。将来の形式変更への移行は記録の再生で済ませる。
- 読み取りは全走査になる。
- compaction: capture 時に記録ファイルが閾値を超えていたら、その場で古い capture 記録を要約レコード1件（`type` は `summary`）に畳み、直近20件の capture 記録は生のまま残す。要約にはテンプレートごとの初見・最終確認・件数・クラス、最後のフルチェック日時、OS ビルド、各ハッシュ（policy / declaration / baseline）、管理対象外ルールの集合（externalKeys）を残し、記録からの導出結果が compaction 前後で一致する。消えたテンプレートも要約に残し続け、剪定しない。未知のレコード種別はそのまま残す。置き換えはロック下で一時ファイル＋rename の原子的な置換とし、`-WhatIf` に対応する。capture の出力に畳んだかどうかを出す。
- 閾値は設定ファイル `settings.json` の `recordsCompactionThresholdBytes` で、デフォルトは 8MiB（8388608）。0 で compaction を無効化できる。設定はすべて非負整数とし、未知のキー、負数、整数でない値は検証エラーとする。設定項目はこの閾値、バックアップ保持（`backupRetentionDays` デフォルト90・0で無期限、`backupMaxCount` デフォルト0=無限、`backupMinKeep` デフォルト10）、フルチェック間隔（`fullCheckIntervalDays` デフォルト30）である。

## 9. ファイル配置

- 設定ディレクトリの解決順序は、明示指定（`-ConfigDir` 相当）＞ `XDG_CONFIG_HOME` ＞ Windows 既定（`%APPDATA%`）とする。
- desired・ポリシー・記録・snapshot はすべて config 配下に置く単純形とする。ファイル名はディレクトリ内で固定でよい。
- 設定ディレクトリ単位の排他ロック（ロックファイルを開きっぱなしにする方式）で、自分のファイルを変更する操作（capture、backup 保持削除、compaction 等）を直列化する。ロック取得失敗時はエラー終了（終了コード2）とし、保持者（pid・ホスト・開始時刻）を表示する。読み取り専用コマンドはロックなしで読める。
- ファイル書き込みは一時ファイル＋rename の原子的置換とする（snapshot、宣言、設定等）。記録の append はロック下で1行を一括書き込みする。

## 10. ゴミ検出

無視する処分とゴミ検出は分離し、ignore 対象でもゴミ信号は走査する。
ゴミ判定は理由付き報告までとし、OS 上の削除はユーザーが手動で行う。そのためのコマンド文字列と情報を提示する。

適用する確認は、capture 時にルール記録へ保存されたクラス定義の `garbage.checks` で決める（クラス名では決めない）。確認プリミティブの語彙は `duplicate`（完全重複・同一テンプレート重複）、`deviation`、`serviceExists`、`programExists`、`ownerExists`、`interfaceExists`、`hnsNetworkExists`、`packageFamilyInstalled`、`groupPackageInstalled`、`groupVersionMatchesInstalled` である。`garbage.deletion` が `reportOnly` のルールは、どの信号でも削除コマンドを持たず、候補一覧（テキスト・`-Json`）にだけ出る。デフォルトの割り当ては次のとおりで、正本は `src/default-policies.json` である。

| ID | `deletion` | `checks` | 信号 |
| --- | --- | --- | --- |
| inbox | reportOnly | `["deviation", "serviceExists"]` | 未宣言の逸脱（`baseline-deviation`）、対応サービスが無い（`service-missing`） |
| capability | candidate | `["duplicate", "packageFamilyInstalled", "groupVersionMatchesInstalled", "ownerExists"]` | パッケージファミリーが無い（`package-family-missing`。発行者サフィックスのない値は由来不明 `package-family-unknown-origin` として低確信度で報告し、その信号の accepted 宣言があれば報告しない）、Group 内バージョンがインストール済みと違う（`group-version-mismatch`）、Owner のユーザー SID が無い（`owner-missing`）、重複 |
| guid-package | candidate | `["duplicate", "groupPackageInstalled"]` | リソース参照のパッケージが無い（`package-missing`）／古い（`package-version-old`）、重複 |
| guid-program | candidate | `["duplicate", "programExists"]` | Program 実体が無い（`program-missing`）、重複 |
| hns | candidate | `["duplicate", "interfaceExists", "hnsNetworkExists"]` | InterfaceAlias が現存しない（`interface-missing`。複数値では1つでも現存すれば現存と判定し、全て現存しない場合だけ候補にする）、名前内のネットワーク GUID が現存しない（`hns-network-missing`）、重複 |
| residual | candidate | `["duplicate", "programExists"]` | Program 実体が無い（`program-missing`）、重複 |

Program=Any でポートだけ開いているものはゴミではなく要確認とする。

garbage の各項目には宣言を持たせる。`baseline-deviation` 以外の信号では、そのテンプレートと信号の accepted 宣言とし、候補一覧では理由の後に `Declare:` 行として、JSON では `Declaration` として出す。`baseline-deviation` では逸脱宣言（`kind` は `deviation`、ポリシー ID、ルール名、現在の Enabled）とし、同じく `Declare:` 行と `Declaration` に出す。`garbage -Commands` の削除コマンド出力には `Declare:` 行を混ぜない。accepted 済み信号の抑制は検出後に適用し、重複検出の文脈は保つ。`baseline-deviation` は、逸脱宣言の名前が一致し、宣言した Enabled と現在の Enabled が一致する場合だけ出さない。未宣言の逸脱と、宣言と違う Enabled の逸脱は出す。

重複とみなすのは、実際のパケットに影響する条件が完全一致する場合だけとする。Name の違いは重複を妨げない。Owner は照合条件なので、Owner が違えば条件が違い重複ではない。ただしテンプレートキーは Owner 区分までしか見ないため、同一テンプレートの複数インスタンスは重複候補として報告するにとどめ、完全一致の証明とはしない。capability 形式（`PackageFamilyName` で絞り込む）と guid-package 形式（Package SID で絞り込む）は定義が異なるため、重複とはみなさない。
同一テンプレートの複数インスタンスでは、バージョンで新旧が決まる場合だけ最新を示し、古い側を削除候補とする。Program と Group のどちらからもバージョンが取れず新旧を順序付けできない場合は、どれか1件を削除候補とは呼ばず、全インスタンスを1件ずつ候補一覧に出す。各項目の理由文は同一で、全インスタンスを `Duplicate instance` として名前・DisplayName・Group で対比できる形で並べ、AppContainer Mappings の DisplayName があればその行も続け、最後に1件を残して残りの削除コマンドだけコメントを外すよう指示する。3件以上でも同じで、コメントを外すのはインスタンス数から1を引いた件数である。`garbage -Commands` ではグループにつき1ブロックだけ出し、全インスタンスの削除コマンドをコメント状態で並べるため、そのまま実行しても何も削除されず、残す側を決めてから削除する側の行だけコメントを外せる。`garbage -Json` の各項目の `Command` にも、コメント状態の全削除コマンドを改行区切りで入れる。`-Match` で一部だけに絞っても、理由文と `Command` にはグループ全体の判断材料とコメント状態の全コマンドを残す。`backup -Garbage` では accepted 済み信号を除く全インスタンスを対象にする。`garbage.deletion` が `reportOnly` のインスタンスについては削除コマンドを出さず、混在する場合は削除候補であるインスタンスのコマンドだけをコメント状態で並べ、全件が `reportOnly` の場合は削除コマンドを出さない。いずれの場合も理由文は複数行とし、名前の行の下に DisplayName と Group をインデントして対比できる形で併記する。候補一覧では理由文の各行をインデントして出し、`garbage -Commands` では理由文の各行を PowerShell コメント行として出す。完全重複（`exact-duplicate`）の理由文も同じ複数行の形とする。

ファミリーの存在確認にはパッケージ一覧の capture が要る。全ユーザー分の取得（`Get-AppxPackage -AllUsers`）には管理者権限が要る。
存在確認の対象（インターフェース名、サービス名、HNS ネットワーク GUID）も capture 時に snapshot へ記録し、garbage は snapshot だけで判定する。記録がない・空の場合は不明として、その信号は出さない。HNS ネットワーク一覧は `Get-HnsNetwork` が使える環境でのみ取得する。

AppContainer Mappings の Moniker は、`package-family-missing` と `package-family-unknown-origin` の判断材料として理由文に併記する。同一テンプレート重複（`superseded-version`）でも、削除候補または各インスタンスの `packageFamilyName` に対応するマッピングに DisplayName があれば、それを判断材料として理由文に併記する。インスタンスごとに異なる `packageFamilyName` がある場合は、重複を除いてそれぞれ併記する。マッピング一覧が空の場合は不明として確信度を変えない。パッケージファミリーが未インストールで Moniker もなければ確信度は high のまま、Moniker があれば medium に下げる（マッピングが残っているだけではアプリが生きている証明にはならない）。由来不明（発行者サフィックスなし）で Moniker があれば low から medium に上げる。HKCU は capture ユーザー依存なので、Moniker がないことは、別ユーザーのマッピングに存在しないことの証明にはならない。snapshot の capture ユーザー名で、どのユーザーのマッピングかを確認できる。

## 11. 報告の重大度

- **要確認**（個別表示）: 初出の Inbound Allow（`inbound-allow`）、Program=Any で特定ポートの Inbound Allow（`any-program-specific-port-inbound-allow`、初出かどうかを問わない）、未宣言の inbox 逸脱、基準線ルールがない `deviation` 処分ルール（`deviation-baseline-missing`）、ignore 対象クラスの異常属性、宣言した逸脱が戻されたもの。accepted 済みの信号は出さない
- **要約表示**（件数と代表例）: Outbound の新規テンプレート件数、クラス定義の `summary.countDelta` が真のクラスの件数の前回 capture からの増減（デフォルトでは capability）、SystemDefaults ベースライン自体の変更（前回 capture のベースラインハッシュとの比較）。前回 capture がなければ増減・変更は主張しない
- **別レポート**: ゴミ候補。diff に混ぜず、掃除したいときに見る

## 12. バックアップ

- バックアップは別サブコマンドとし、対象ルールの全情報を JSON に出力する。復元機能は持たない。情報が残っていれば手動で何とかする前提である。
- 保持は `settings.json` で設定可能とする。
  - `backupRetentionDays`: デフォルト90。0 で無期限
  - `backupMaxCount`: デフォルト無限（0）。超えたら古い順に削除
  - `backupMinKeep`: デフォルト10。期間・件数上限より優先して残す
- 削除判定はバックアップサブコマンド実行時と capture 時に行い、消したものは報告に含める。
- 対象は PSNetRules が命名規則どおりに作ったファイルだけとし、ユーザーがリネームしたものや別名で置いたものには触れない。長く残したいバックアップはリネームすれば保持対象から外れる。

## 13. 性能とミュータント

予算の根拠となる実測値:

- ミュータント総数（全13演算子）2,182件。内訳は ConditionForcing 868件、BinaryOperator 380件、ReturnValue 242件、ComparisonOperator 183件など
- ベースラインのテスト一式 158.8秒。段階実行では30件に約27分（約54秒/件）
- PSMutant のメモリ蓄積は約17MB/件で、VM 上限6GBでは1プロセスあたり約300件が限界

予算:

- ユニットテストもミュータントも CLI 全体を対象とし、全13演算子・break 100 を維持する。
- 製品コード総量は2,500行以下を予算とする（入口スクリプト `PSNetRules.ps1` を含む）。テストコードは予算に含めない。
- ファイルを小さく分割し、1シャード150件以下で別プロセス実行する。全体として break 100 を満たせば合格とする。
- テスト実行時間は、ユニット一式30秒以内、ファイル単位の対象テスト5秒以内を目安とする。検証ゲートは子プロセスの壁時計時間で測るため、共有 CPU のばらつきを吸収する上限として60秒で失敗させる。
- ミューテーションテストを含む検証全体の実行時間は Muse の環境（VM 上限6GB）で20分以内を予算とする。Invoke-Verification.ps1 が全体時間を判定し、各ゲート（PSScriptAnalyzer、フォーマット、PSComplexity、markdownlint、Pester、ミューテーション各シャード等）の所要時間を内訳として出力する。予算を超過した場合は、超過分と最大の寄与ゲートを示す。
- 予算はゲート化する。ListOnly でシャードごとの件数を数えて上限超過で失敗し、テスト実行時間も上限で失敗する形とし、後から膨らまないようにする。
- 検証は既定で全シャードを回す。反復作業用に `Invoke-Verification.ps1 -ChangedMutationOnly [-MutationBaseRef <ref>]` で変更分だけに絞れる。基準refの既定は `HEAD`（未コミット・未追跡ファイルが対象）で、コミット済みの変更は `HEAD~1` 等を指定する。対象シャードは機械的に決める: 変更した内部部品自身のシャードに加え、その部品の関数を直接・間接に呼ぶ部品のシャードも含める。呼び出し関係は `src/` の関数定義と参照から導出するので、対応表がコードとずれることがない。変更テストファイルはそれを列挙するシャード、変更シャード設定はそのシャード、共有基盤（ルートモジュール、デフォルトポリシー、`tests/Common`、検証スクリプト自体、古いモジュールが残ったセッションの確認スクリプト）の変更は全シャードを選ぶ。回さなかったシャードはサマリに Skipped と明示し、合格として数えない。変更分モードは反復用であり、マージ前の全シャード実行の代わりにはならない。
- 性能側も capture の列挙後処理と report に目標秒数を置き、数百件規模のフィクスチャで測る。`Measure-Performance.ps1` が合成 inventory（デフォルト600件）で capture 後処理（目標5秒）と report（目標2秒）を測り、超過で終了コード1を返す。Windows 実機の列挙コストは分けて測る。検証では合成4件のスモーク実行を行い、補助スクリプトが内部の形からずれていないことを確認する。あわせて、同じパスの古いモジュール（Config部品が `Read-NRJsonFile` を欠く形を現在のファイルから機械的に作る）を先に読み込み、部品を現在版に置き換えた同じセッションで `Measure-Performance.ps1`（合成4件）と `PSNetRules.ps1` の `init`／`validate`（一時設定ディレクトリ、OS は変更しない）が成功することも検証する。入口はルートモジュールを `-Force` で読み直し、内部部品もすべて再実行されるため、ファイルを更新してもコンソールを再起動しなくてよい。モジュールに保持すべきセッション状態はない。改行は `.gitattributes` で LF に固定し、`core.autocrlf=true` のチェックアウトでも正規形と一致させる。

設計規則:

- 公開モジュールは `src/PSNetRules.psm1` だけとし、Config・Policy等の内部部品はモジュールではなく実装ファイルとしてルートモジュールがdot-sourceする。外部へ公開するのは `Invoke-NRCommand` だけであり、内部部品同士のimportやグローバル公開はしない。テストはルートモジュールを読み込み、`InModuleScope PSNetRules` の中で内部関数を呼ぶ。

- ConditionForcing が最大勢力なので、分岐を減らすことが一番効く。表駆動のディスパッチ、データで表せるものはデータで表す。
- 汎用ヘルパー（任意のオブジェクトを比較する等）は分岐の塊になるので作らない。型の決まったレコードを扱う。
- 意味のある責務の境界で関数を分ける。単なる処理の委譲しかしていない薄いラッパーは増やさない。関数数をミュータント数削減のために制限しない。小さい関数には責務の局所化、テスト単位の明確化、複雑性の分離という利点がある。
- PowerShell では値の出力とスコープの終了を区別する。`return <expr>` は ReturnValue 演算子（`return $null` への変異）の対象になるが、関数の最後の値出力に return は必須ではない。早期終了には return を使い、値の出力はパイプラインで行う形を基本とする。ただし意図しない出力が混ざらないよう注意する。
- null の扱いは境界で確定し、内部では不変条件を前提にする。各関数がそれぞれ null を確認するのではなく、入口で不変条件を確立する。ただし null 自体が有効な業務上の値の場合は、境界で排除せず値として扱う。

品質ゲートは PSComplexity（`PSNetRules.PSComplexity.ps1` を実行し、`src/` の Cyclomatic / Cognitive とも上限15）、PSScriptAnalyzer 0件（`PSNetRules.PSScriptAnalyzer.ps1` を実行し、ルートと `contract-tests/` のスクリプトが対象。カスタムルール含む。`src/` と `tests/` はこの解析の対象外で、フォーマットによる構文確認と Pester・ミューテーション・複雑度で確認する）、フォーマット（全PowerShellファイル（`*.ps1`・`*.psm1`・`*.psd1`、ルートの補助スクリプトと `contract-tests/` を含む）が `FormatterSettings.psd1` による PSScriptAnalyzer `Invoke-Formatter` の正規形であること。行末空白を除去し、LF・末尾改行1つに正規化した形を正規形とし、`Format-Code.ps1` で適用、`Format-Code.ps1 -Check` で検査する）、Pester カバレッジ99%を基準とし、カバレッジの分母は製品コード全体（ルートモジュール `src/PSNetRules.psm1`、内部部品 `src/PSNetRules.*.ps1`、入口 `PSNetRules.ps1`）とする。README と文書（本仕様書、`docs/report-and-declare-formats.md`、`docs/windows-firewall-rule-model.md`）は markdownlint（設定は `.markdownlint.yaml`）で検査し、違反0件を基準とする。

入口・補助スクリプトの棚卸しは次のとおりである。通常検証で実行しないものは、理由と代替確認を明示する。

| スクリプト | 通常検証での扱い |
| --- | --- |
| `PSNetRules.ps1` | 古いモジュールが残ったセッションで一時設定への `init`／`validate` を実行する。全コマンドの処理は CLI 単体テストで確認し、実機列挙を伴う確認は実機確認に分ける |
| `Measure-Performance.ps1` | 合成4件を新規セッションと古いモジュールが残ったセッションで実行する。600件の性能測定は手動実行とする |
| `Invoke-Verification.ps1` | 検証自体の入口として実行する。自己を入れ子実行はしない |
| `Format-Code.ps1` | `-Check` を実行する。書き込む適用モードは通常検証では実行せず、同じ列挙と正規化を検査モードで確認する |
| `PSNetRules.PSComplexity.ps1` | 複雑度ゲートとして実行する |
| `PSNetRules.PSScriptAnalyzer.ps1` | 解析ゲートとして実行する |
| `tests/Run-UnitTests.ps1` | Pester とカバレッジのゲートとして実行する |
| `tests/Invoke-StaleSessionCheck.ps1` | 古いモジュールが残ったセッションのゲートとして実行する |
| `contract-tests/Run-ContractTests.ps1` | Windows の管理者コンソールが前提のため通常検証では実行しない。代替として全 PowerShell ファイルのフォーマット（構文確認を含む）と `contract-tests/` の PSScriptAnalyzer を行い、実行確認は実機で行う |
| `contract-tests/Invoke-RealMachineCheck.ps1` | Windows 実機の管理者／通常ユーザー確認用で、通常検証では実行しない。代替確認と実行確認は前行と同じとする |

予算の根拠: 代表ロジック（分類述語・ポリシー評価・テンプレートキー正規化・重大度判定）145行のスパイクでは、全13演算子でミュータント96件（約0.66件/行）、全体63秒（約0.56秒/件）、ピーク RSS 約437MBだった。150件シャードでもメモリは十分収まり、600〜800件全体でも直列で約10分程度の見込みであることから、上記のシャード上限と全体20分を予算とする。

mock の適切さの担保: mock が正しくないと実装も正しくならないため、mock 自体を検証する。Provider の `Get-NRInventory` が返す inventory の形の契約を `tests/Common/PSNetRules.InventoryShape.ps1` に一元化し、単体テストでは偽 cmdlet から作った inventory に、実機契約テスト（`contract-tests/PSNetRules.Contract.Tests.ps1`、読み取り専用・管理者前提・pwsh）では実 cmdlet から列挙した inventory に、同一の検証を当てる。どちらかがずれれば対応するスイートが落ちる。検証コードはテスト側に置き、製品コード行数予算を圧迫しない。実機確認は `contract-tests/Invoke-RealMachineCheck.ps1` で行う。

## 14. コマンド体系

コマンドなしで呼び出すと、全コマンドと主要オプションの一覧（ヘルプ）を出して終了コード0で終わる。不明なコマンドでも、不明である旨とヘルプを出して終了コード2で終わる。各コマンドのオプションは次のとおりで、`-ConfigDir <path>` は全コマンド共通である（各行にも明記する）。

- `init [-ConfigDir <path>] [-WhatIf]`: 設定ディレクトリと空の宣言ファイルを作る。デフォルトポリシーはコピーせず参照する。初回だけ使う。
- `capture [-ConfigDir <path>] [-Full] [-WhatIf]`: 管理者コンソールで実行する。`-Full` は inbox 系の全フィールド照合を強制する。snapshot 上書き、記録追記、compaction、バックアップ保持判定まで行い、最後に件数サマリを出す。
- `report [-ConfigDir <path>] [-Json]`: 要確認（Attention）と要約（Summary）を出す。各項目には次の一手として、宣言用 JSON スニペット（`Snippet`、構造化形は `Declaration`）か実行用コマンド文字列（`Command`）を添える。`-Json` では `Attention` / `Summary` / `ExitCode` を持つオブジェクトを出す。出力形式の詳細は `docs/report-and-declare-formats.md` に定める。
- `garbage [-ConfigDir <path>] [-Match <述語>] [-Commands] [-Json]`: ゴミ候補の別レポート。`-Match` は候補ルールへの述語絞り込みで、検出自体は全ルールを文脈として行う。理由と確信度を付け、`-Commands` で削除コマンド文字列をまとめて出す。`-Json` では候補一覧を JSON で出し、各項目は `Name`・`Class`・`Signal`・`Confidence`・`Reason`・`Detail`・`Command`・`Declaration` を持つ。候補一覧では理由の後に `Declare:` 行として同じ宣言を出し、`-Commands` には混ぜない。accepted 済みの信号と、逸脱宣言どおりに実現している `baseline-deviation` は出さない。`garbage.deletion` が `reportOnly` のルールの信号（デフォルトでは inbox の `baseline-deviation`、`service-missing`）は候補一覧には出るが、`-Commands` には含まれず、`Command` は空文字列である。通常は各コマンドの直前に、確信度・シグナル（同一ルールの複数シグナルは集約）・DisplayName・Direction/Action/Enabled・プロトコル/ポート・Group・Program または Package を1行の PowerShell コメントとして付け、理由は行ごとにコメント化して続ける。GUID 名でも消してよいか判断できるようにするためである。候補一覧にも同じ判断材料（Group を含む）を添え、理由の各行をインデントして出す。バージョンで新旧を順序付けできない同一テンプレート重複は例外で、全インスタンスを候補一覧と `-Json` に1件ずつ出し、同一の理由文で全インスタンスを対比する。`-Commands` ではグループにつき1ブロックだけ出し、見出しにインスタンス数と1件を残す指示を付け、全インスタンスの削除コマンドをコメント状態で並べる。各項目の `Command` もコメント状態の全削除コマンドを改行区切りで持ち、`-Match` で一部だけに絞ってもグループ全体の理由文と全コマンドが残る。
- `explain [-ConfigDir <path>] -Name <ルール名>`: そのルールの分類、クラス定義と処分上書きの各条件の判定、異常チェック結果、記録上の初見・最終確認を JSON で出す。`-Name` はルールの Name（完全一致）で必須である。snapshot に無い名前は、宣言と記録から答える。出力は snapshot 時点の内容であり、OS の現在の状態ではない。出力フィールドは次のとおりである。
  - `Name`: 指定されたルール名。`Found`: snapshot にその名前のルールがあるかどうか。`CapturedAt`: snapshot の capture 日時（snapshot の `capturedAt`）。
  - `Rule`: snapshot のルール記録そのもの（全フィールド）。見つからなければ null。
  - `Disposition`: 現在のポリシーで再評価した結果（`Class`、`ClassPolicyId`、`Disposition`、`PolicyId`、`Baseline`、`Anomalies`、`Identity`、`Garbage`、`Summary`、`Evaluated`）。`Evaluated` は評価した各項目について `List`（`classDefinitions` / `dispositionOverrides`）、`PolicyId`、`Matched`、各条件の判定 `Conditions` を持つ。見つからなければ null。
  - `Anomalies`: 異常チェックで引っかかった異常名の一覧。`DeclaredDeviation`: その名前の逸脱宣言の一覧。
  - `FirstSeen` / `LastSeen`: 記録上のテンプレートの初見・最終確認日時。記録がなければ null。
  - `RecordTemplates`: snapshot に無い場合に、記録から名前を含むテンプレートを引いた一覧（見つかった場合は空）。
- `validate [-ConfigDir <path>] [-Json]`: 設定（`settings.json` を含む）・ポリシー・宣言の検証。全体一致のクラス定義がないポリシーもここで検証エラーとする。到達不能ポリシーの警告もここで行う。`-Json` では `Errors` / `Warnings` / `Valid` を出し、`Errors` には `settings.json` の検証エラーも含め、エラーがあれば `Valid` は false とする。
- `policy [-ConfigDir <path>] [-Json]`: 現在のポリシーを最新 capture へ適用したら処分、クラス、または PolicyId が変わるルールの一覧を出す。`-Json` では変更一覧を JSON で出す。ここでいう policy は分類ポリシーのことであり、Windows のグループポリシーではない。
- `backup [-ConfigDir <path>] [-Name <ルール名>] [-TemplateKey <キー>] [-Garbage] [-Match <述語>] [-WhatIf]`: 対象ルールの全情報をバックアップファイルへ JSON 出力する。対象指定は名前（`-Name`）、テンプレート（`-TemplateKey`）、ゴミ候補一括（`-Garbage`）、述語（`-Match`）で、複数指定した場合は和集合とする。`-Garbage` は accepted 済みの信号を対象に含めない。
- `search [-ConfigDir <path>] [-Match <述語>] [-Json]`: ポリシーのマッチ条件と同じ述語エンジンを使う。`-Json` では一致ルールを JSON で出す。述語評価はポリシー・search・backup 対象指定・garbage 絞り込みで共用する。述語のテキスト形式は `field=value`（等値）／`field~regex`（正規表現、name・group・owner・program・displayName・packageFamilyName・groupPackageName のみ）をカンマ区切りで AND する形とする（例: `direction=Inbound,program~Dropbox,enabled=true`）。真偽フィールド（inSystemDefaults・hasPackage・hasPackageFamilyName・hasGroupPackageName・enabled）は `true`／`false` を取る。search では空文字列は全件一致とし、backup と garbage では `-Match` 省略・空文字列を述語指定なしとする。正規表現値にカンマは含められない。
- `declare [-ConfigDir <path>] [-InputFile <path>] [-WhatIf]`: 宣言 JSON を標準入力か `-InputFile` のファイルから受け取り、宣言ファイルにマージする。受け入れる形式は、種別付き宣言オブジェクト1件、その配列、`report -Json` の出力全体の3つである。report 形式では `Attention` の各項目の `Declaration` のうち `null` でないものだけを取り込み、1件もなければエラーとする。`Summary` は取り込まない。同じ identity の宣言が既にある場合、内容が同じなら無変更、違うなら差分を表示して置き換える。マージ結果は検証を通してから、ロック下で原子的に書き込む。壊れた入力は受け付けない。これは自分の宣言ファイルの書き換えであり、OS への副作用ではない。入力形式の詳細は `docs/report-and-declare-formats.md` に定める。

共通事項:

- 全コマンド共通で `-ConfigDir <path>` を受ける。
- `-Json` を持つコマンド（report、garbage、validate、policy、search）は JSON 出力に切り替える。explain は常時 JSON 出力である。
- 終了コードは 0=要確認なし、1=要確認あり、2=エラーとする。コマンドなしのヘルプ表示は0、不明なコマンドのヘルプ表示は2とする。
- `-WhatIf` は自分のファイルを変更する操作（init、capture、backup、declare、compaction、バックアップ保持削除）にだけ付ける。
- コマンドに関係ないオプションが指定された場合は、黙って無視せずエラー（終了コード 2）とする。

## 15. 未決事項

- なし
