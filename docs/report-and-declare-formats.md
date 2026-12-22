# report 出力形式、declare 入力形式、declarations.json

`report` の出力形式、`declare` が受け入れる入力形式、
宣言ファイル `declarations.json` の形式を定める。
宣言の意味論は `docs/spec.md` の5節と6節、
コマンド体系は14節を参照する。

## report の出力

`report` は最新 capture の snapshot と宣言ファイルを照合し、
要確認項目（Attention）と要約（Summary）を出す。
`-Json` の有無で形式が変わる。内容は同じである。

### テキスト形式（既定）

要約を先に出し、続けて要確認項目を1件ずつ出す。
要確認項目がなければ要約の後に `Nothing needs attention.` を出す。

```text
Captured: <capture日時>  Rules: <ルール件数>  FullCheck: <True|False>
Classes: <クラス名>=<件数> ...
管理対象外ストア由来: <由来> <件数>件（PersistentStoreのみ管理しています）
[undeclared-nrpt] .example.invalid
  Undeclared nrpt '.example.invalid'
  Declare: {"kind":"nrpt","namespace":[".example.invalid"],...}
```

要確認項目の各行の意味は次のとおり。

- `[<Kind>] <Name>`: 項目の種別と対象の名前（後述の `Kind` と `Name`）。
- 次の行（字下げ）: 詳細説明（後述の `Detail`）。
- `Declare: <JSON>`: 現状を受け入れる場合の宣言用 JSON スニペット。
  ある項目だけに出る。
- `Command: <コマンド文字列>`: 宣言どおりに OS 側を直す場合に
  手動で実行するコマンド文字列。ある項目だけに出る。
  PSNetRules 自身はこのコマンドを実行しない。

要約には、capture 日時、ルール件数、フルチェックかどうか、
クラス別件数、管理対象外ストア由来（GPO/MDM/Dynamic 等）の件数と
前回からの減少、プロファイル実効値（ActiveStore）と
PersistentStore 設定値の差（プロファイルごとに、差のある項目を複数行で
出し、項目名の下に PersistentStore（設定値）と ActiveStore（実効値）を
対比する。`NotConfigured` は未設定で実効値では既定値に解決されることを
併記し、空値は「（空）」と表示する）、Outbound 新規テンプレート件数、
クラス定義の `summary.countDelta` が真のクラスの増減（デフォルトでは capability 系）、SystemDefaults ベースラインの変化、
未宣言の Dynamic Keyword（宣言用スニペット付き）が出る。
該当がない要約行は出ない。管理対象外ストア由来の行だけは
0件でも「管理対象外ストア由来: なし」と常に出る。

### JSON 形式（`-Json`）

次の3つのキーを持つオブジェクトを出す。

```json
{
  "Attention": [ { "Kind": "...", "Name": "...", "Detail": "...",
                   "Snippet": "...", "Command": "...",
                   "Declaration": { "kind": "..." } } ],
  "Summary": { "...": "..." },
  "ExitCode": 1
}
```

- `Attention`: 要確認項目の配列。なければ空配列。
- `Summary`: 要約。テキスト形式の要約行に対応する値を持つ
  （`capturedAt`、`fullCheck`、`classCounts`、`ruleCount`、
  `nrptCount`、`packageCount`、`externalCounts`、`externalRemoved`、
  `profileActiveDiff`、`dynamicUndeclared`、`delta`）。
  `profileActiveDiff` の各要素はプロファイル名 `Name` と、差のある
  項目の配列 `Fields` を持ち、`Fields` の各要素は項目名 `Field`、
  PersistentStore の設定値 `Persistent`、ActiveStore の実効値
  `Active`（いずれも生の値。空値は空文字列、`NotConfigured` はそのまま）
  を持つ。テキスト形式では項目ごとに複数行で対比し、`NotConfigured`
  の意味と空値「（空）」を併記する。
  `dynamicUndeclared` の各要素は `Keyword`、`Snippet`、
  `Declaration` を持つ。`delta` は `OutboundNew`（Outbound 新規
  テンプレート件数）、`ClassDeltas`（`summary.countDelta` が真の
  クラス名から前回 capture からの件数増減への対応。前回 capture が
  なければ空）、`BaselineChanged`（SystemDefaults ベースラインが
  変わったかどうか）を持つ。
- `ExitCode`: 要確認項目があれば `1`、なければ `0`。
  プロセスの終了コードも同じ値になる。エラー時は終了コード `2` で、
  JSON は出ない。

### Attention 項目のフィールド

| フィールド | 意味と用途 |
| --- | --- |
| `Kind` | 項目の種別を表す文字列。下表参照。 |
| `Name` | 対象の名前。ルール名、プロファイル名（小文字化した identity）、NRPT の namespace 集合、テンプレートの代表ルール名など、種別ごとに決まる。 |
| `Detail` | 人が読む詳細説明。テキスト形式の2行目と同じ内容。 |
| `Snippet` | 現状を受け入れる宣言の JSON 文字列。受け入れる選択肢がない項目では空文字列。テキスト形式の `Declare:` 行と同じ内容。 |
| `Command` | 宣言どおりに OS 側を直すためのコマンド文字列。直す選択肢がない項目では空文字列。手動実行用で、PSNetRules は実行しない。 |
| `Declaration` | `Snippet` と同じ宣言の構造化オブジェクト。受け入れる選択肢がない項目では `null`。`declare` が取り込むのはこの値である。 |

`Snippet` と `Command` は「受け入れる」か「直す」かの二択の提示である。
両方ある項目、片方だけの項目、どちらもない項目がある。
どちらもない項目は、宣言の手編集やルールの削除など、
提示できない対処が必要なものである。

`Kind` の一覧は次のとおり。

| Kind | 意味 |
| --- | --- |
| `undeclared-deviation` | inbox 系ルールの Enabled が基準値と違い、逸脱宣言がない |
| `deviation-baseline-missing` | `deviation` 処分だが基準線ルール（SystemDefaults の同名ルール）がなく、比較できない |
| `declared-deviation-not-realized` | 逸脱宣言があるが Enabled が宣言と違う |
| `undeclared-field-deviation` | inbox 系ルールの Enabled 以外の項目が基準値と違う |
| `orphan-declaration` | 逸脱宣言の対象ルールが存在しない |
| `duplicate-template` | 同じテンプレートキーのルールが複数ある |
| `class-anomaly` | ignore 対象クラスのルールにクラスらしくない属性がある |
| `inbound-allow` | 初出の有効な Inbound Allow ルールで、Program=Any かつ特定ポートではないもの。Detail に初出であることを書く |
| `any-program-specific-port-inbound-allow` | Program=Any で特定ポートの有効な Inbound Allow ルール。初出かどうかを問わず、Detail に初出かどうかを書く |
| `new-external-inbound-allow` | 管理対象外ストア由来の新しい Inbound Allow ルール |
| `undeclared-profile` / `undeclared-nrpt` | 宣言のないプロファイル / NRPT |
| `profile-mismatch` / `nrpt-mismatch` / `dynamicKeyword-mismatch` | 宣言と実態が違う |
| `declared-profile-missing` / `declared-nrpt-missing` / `declared-dynamicKeyword-missing` | 宣言した対象が存在しない |
| `duplicate-profile` / `duplicate-nrpt` / `duplicate-dynamicKeyword` | 同じ identity の対象が複数ある |

未宣言の Dynamic Keyword は要確認ではなく要約
（`Summary.dynamicUndeclared`）に出る。

## declare の入力

`declare` は宣言 JSON を標準入力か `-InputFile <path>` のファイルから
受け取り、宣言ファイルにマージする。受け入れる形式は3つある。

### 1. 単一宣言

`kind` を持つ宣言オブジェクト1件。

```json
{"kind":"nrpt","namespace":[".example.invalid"],"nameServers":["0.0.0.0"]}
```

### 2. 宣言配列

宣言オブジェクトの配列。まとめて取り込む。

```json
[{"kind":"accepted","templateKey":"...","signal":"service-missing"},
 {"kind":"profile","name":"Public","enabled":true}]
```

### 3. report 形式

`report -Json` の出力全体をそのまま渡せる。

```powershell
pwsh -NoProfile -File .\PSNetRules.ps1 report -Json | pwsh -NoProfile -File .\PSNetRules.ps1 declare
```

この形式では、`Attention` 配列の各項目の `Declaration` のうち
`null` でないものだけを宣言として取り込む。
`Declaration` がない項目と `null` の項目は読み飛ばす。
`Snippet` と `Command` は取り込まず、実行もしない。
`Summary` と `ExitCode` は使わない。したがって
`Summary.dynamicUndeclared` の宣言はこの形式では取り込まれない。
取り込む場合は、その `Declaration`（または `Snippet` の JSON）を
単一宣言か宣言配列の形式で渡す。

`Attention` の中に取り込める `Declaration` が1件もない入力は
エラーになる。要確認項目があっても、全項目の `Declaration` が
`null` なら同じくエラーである。

garbage の出力全体は declare の入力形式ではない。
`garbage -Json` の各項目には `Declaration` があるので、
信号で絞って `Declaration` だけを抽出し、宣言配列として渡す。
例えば `service-missing` だけを一括で確認する場合は次のとおりである。

```powershell
pwsh -NoProfile -File .\PSNetRules.ps1 garbage -Json | ConvertFrom-Json | Where-Object { $_.Signal -eq 'service-missing' } | ForEach-Object { $_.Declaration } | ConvertTo-Json | pwsh -NoProfile -File .\PSNetRules.ps1 declare -WhatIf
```

問題なければ `-WhatIf` を外して取り込む。
`baseline-deviation` の `Declaration` は accepted 宣言ではなく
逸脱宣言である。パイプラインの両端を子 pwsh で実行するのは、
同じ pwsh セッション内のパイプラインでは左側の出力が
`declare` の標準入力へ渡らず、`declare` が標準入力待ちになるためである。
子 pwsh 同士なら、左側の標準出力が右側の標準入力へ渡る。

### kind の一覧

宣言オブジェクトは `kind` で種別を表す。未知の `kind`、
未知のフィールド、identity のない宣言はエラーになる。

| kind | identity | 主な項目 |
| --- | --- | --- |
| `deviation` | `name` | `policy`、`name`、`enabled` |
| `accepted` | `templateKey` と `signal` の組 | `templateKey`、`signal` |
| `profile` | `name`（Domain / Private / Public） | `name` とプロファイル全17項目 |
| `nrpt` | 正規化した `namespace` 集合 | `namespace` と NRPT 全16項目 |
| `dynamicKeyword` | `keyword` | `keyword`、`addresses`、`autoResolve` |

各項目の詳細は後述の「declarations.json」を参照する。

### マージの規則とオプション

- 同じ identity の宣言が既にある場合、内容が同じなら無変更
  （`Unchanged ...` と表示）、違うなら差分を表示して置き換える
  （`Replaced ...`）。新しい identity は追加する（`Added ...`）。
- マージ結果は検証を通してから、ロック下で原子的に書き込む。
  検証に落ちる入力は受け付けず、宣言ファイルは変わらない。
- `-InputFile <path>`: 標準入力の代わりにファイルから読む。
- `-WhatIf`: 宣言ファイルに書き込まず、追加・置換・無変更の
  表示だけを行う。report 形式の取り込み内容の確認にも使える。
- `-ConfigDir <path>`: 全コマンド共通。宣言ファイルの場所を決める。

`declare` は自分の宣言ファイルだけを変更し、OS へは副作用を持たない。
OS 側を直す場合は、report の `Command` を手動で実行する。

## declarations.json

宣言ファイルは、ユーザーの意図だけを置くファイルである。
ルールのコピーは置かない。`declare` で取り込むほか、
手で編集してよい。宣言の削除は手編集で行う
（対象が消えた宣言は report で報告されるが、自動では除去されない）。

### ファイル配置

設定ディレクトリ直下の `declarations.json` である。
設定ディレクトリの解決順序は、明示指定 `-ConfigDir`、
絶対パスの `XDG_CONFIG_HOME` 配下の `PSNetRules`、
絶対パスの `%APPDATA%` 配下の `PSNetRules` の順である。
相対パスの `XDG_CONFIG_HOME` / `%APPDATA%` は無視される。

`init` は、ファイルがなければ空の宣言ファイルを作る。
既にあれば上書きしない。ファイルがなくても読み取りは
空の宣言として扱われるが、通常は `init` で作ってから使う。

### セクション構成

トップレベルは、種別ごとのセクションを持つオブジェクトである。
各セクションは宣言オブジェクトの配列である。

```json
{
  "deviations": [
    {"kind": "deviation", "policy": "inbox",
     "name": "RemoteDesktop-UserMode-In-TCP", "enabled": true}
  ],
  "accepted": [
    {"kind": "accepted", "templateKey": "residual|Inbound|Allow|TCP|12345|Any|Any|none|example service", "signal": "any-program-specific-port-inbound-allow"}
  ],
  "profiles": [
    {"kind": "profile", "name": "Public", "enabled": true,
     "defaultInboundAction": "Block"}
  ],
  "nrpt": [
    {"kind": "nrpt", "namespace": [".example.invalid"],
     "nameServers": ["0.0.0.0"], "displayName": "Block example.invalid"}
  ],
  "dynamicKeywords": [
    {"kind": "dynamicKeyword", "keyword": "example",
     "addresses": ["192.0.2.1"], "autoResolve": false}
  ]
}
```

| セクション | kind | 内容 |
| --- | --- | --- |
| `deviations` | `deviation` | inbox 系ルールの逸脱宣言 |
| `accepted` | `accepted` | テンプレートと信号の組の受容宣言 |
| `profiles` | `profile` | プロファイルの宣言集合 |
| `nrpt` | `nrpt` | NRPT ルールの宣言集合 |
| `dynamicKeywords` | `dynamicKeyword` | Dynamic Keyword の宣言集合 |

セクションが欠けていれば空として扱う。
セクションの値が配列でなくオブジェクト1件でも、1件の配列として読む。
未知のトップレベルセクションは読み飛ばされる。
ただし `declare` が書き直すときに未知のセクションは残らない。

セクション内の宣言では `kind` を省略できる。
省略時はセクションの kind として読む。
`kind` を書く場合はセクションと一致させること。
`declare` が書くファイルでは全宣言に `kind` が付き、
5セクションすべてが出力される。

### 各 kind のフィールドと identity

書けるフィールドは kind ごとに決まっている。
一覧にないフィールドは検証エラーになる。
identity は、同じ宣言かどうかを判定するキーである。
identity の比較では大文字小文字を区別しない。

#### deviation（逸脱宣言）

| フィールド | 型 | 意味 |
| --- | --- | --- |
| `kind` | 文字列 | `"deviation"` |
| `policy` | 文字列 | 適用ポリシーの ID。省略できるが、書く場合は有効なポリシー ID でなければならない |
| `name` | 文字列 | ルール名。identity |
| `enabled` | 真偽値 | 宣言する Enabled の値。必須 |

#### accepted（受容宣言）

| フィールド | 型 | 意味 |
| --- | --- | --- |
| `kind` | 文字列 | `"accepted"` |
| `templateKey` | 文字列 | 受け入れるテンプレートキー。`signal` と合わせて identity。report や garbage のスニペットから取るのが確実である |
| `signal` | 文字列 | 受け入れる信号。必須で、`templateKey` と合わせて identity |

`signal` の語彙は、report の `inbound-allow`、
`any-program-specific-port-inbound-allow` と、garbage の
`service-missing`、`program-missing`、`package-missing`、
`package-version-old`、`package-family-missing`、
`package-family-unknown-origin`、`group-version-mismatch`、
`owner-missing`、`interface-missing`、`hns-network-missing`、
`exact-duplicate`、`superseded-version` である。
`baseline-deviation` は accepted の signal ではなく、
逸脱宣言で受け入れる。同じテンプレートでも信号が違えば
別宣言として共存でき、同じテンプレートキーと signal の組の
重複だけが検証エラーになる。強い側の
`any-program-specific-port-inbound-allow` を受け入れれば
`inbound-allow` も覆い、逆は覆わない。

#### profile（プロファイル）

identity は `name` で、値は `Domain` / `Private` / `Public` の
いずれかでなければならない。

| フィールド | 型 |
| --- | --- |
| `kind` | 文字列（`"profile"`） |
| `name` | 文字列（identity） |
| `enabled` | 真偽値 |
| `defaultInboundAction`、`defaultOutboundAction` | 文字列 |
| `allowInboundRules`、`allowLocalFirewallRules`、`allowLocalIPsecRules` | 文字列 |
| `allowUserApps`、`allowUserPorts`、`allowUnicastResponseToMulticast` | 文字列 |
| `notifyOnListen`、`enableStealthModeForIPsec` | 文字列 |
| `logFileName` | 文字列 |
| `logMaxSizeKilobytes` | 数値 |
| `logAllowed`、`logBlocked`、`logIgnored` | 文字列 |
| `disabledInterfaceAliases` | 文字列の配列 |

`enabled` 以外の真偽値らしく見える項目
（`notifyOnListen`、`logAllowed` など）は文字列であり、
`"True"` / `"False"` / `"NotConfigured"` のような値を取る。
宣言照合は PersistentStore に対して行う。
書いた項目だけが照合されるので、一部だけ書くこともできる。

#### nrpt（NRPT ルール）

identity は `namespace` の集合を正規化したもの
（各要素の前後空白除去・小文字化・ソート）である。
Windows 側の GUID（id）は宣言に書かない。書くと未知フィールドになる。

| フィールド | 型 |
| --- | --- |
| `kind` | 文字列（`"nrpt"`） |
| `namespace` | 文字列の配列（identity） |
| `nameServers`、`daNameServers` | 文字列の配列 |
| `daEnable`、`dnsSecEnable` | 真偽値 |
| `ipsecTrustAuthority`、`daIPsecEncryptionType`、`daIPsecRequired` | 文字列 |
| `daProxyServerName`、`daProxyType`、`nameEncoding` | 文字列 |
| `dnsSecIPsecEncryptionType`、`dnsSecIPsecRequired`、`dnsSecValidationRequired` | 文字列 |
| `displayName`、`comment` | 文字列 |

書いた項目だけが照合される。

#### dynamicKeyword（Dynamic Keyword）

identity は `keyword` である。

| フィールド | 型 |
| --- | --- |
| `kind` | 文字列（`"dynamicKeyword"`） |
| `keyword` | 文字列（identity） |
| `addresses` | 文字列の配列 |
| `autoResolve` | 真偽値 |

書いた項目だけが照合される。

### 型の正規化

読み取り時に、フィールドの型へ寄せられる。

- 真偽値: `true` と文字列 `"True"` が真、それ以外は偽。
- 数値: 数値として読む。`null` は `0`。
- 配列: 配列でなければ1要素の配列として読み、要素は文字列化する。
  `null` は空配列。
- 文字列: 文字列化する。`null` は空文字列。
  真偽値を書くと `"True"` / `"False"` になる。

比較では配列の順序と大文字小文字を区別しない。
手編集では、型どおりに書くのが確実である
（真偽値は `true` / `false`、配列は配列、数値は数値）。

### 手編集時の注意

- 編集したら `validate` で検証する（次項）。
- identity が空の宣言（`name` / `templateKey` / `keyword` が
  空文字列、accepted の `signal` が欠けているか空、
  `namespace` が欠けているか空）は検証エラーになる。
- accepted の `signal` が語彙にない場合は検証エラーになる。
- 同じ kind で identity が重複する宣言は検証エラーになる。
  NRPT は namespace 集合が同じなら重複である。
- 未知のフィールドは検証エラーになる。
  フィールド名のタイプミスはここで見つかる。
- `deviation` は `enabled` が必須である。
  `policy` を書く場合は有効なポリシー ID にする。
- `profile` の `name` は `Domain` / `Private` / `Public` の
  いずれかにする。
- JSON として壊れている場合や、未知の `kind` が書かれている場合は、
  読み取り自体がエラーになり、コマンドは終了コード `2` で終わる。
  `validate` のエラー一覧には出ない。
- 宣言を消すときは、該当オブジェクトをセクションから取り除く。
  対象が消えた宣言は report で
  `orphan-declaration` などとして報告されるが、自動削除はされない。
- `declare` 実行中は設定ディレクトリのロックが取られる。
  手編集と `declare` を同時に行わないこと。
  `declare` の書き込みは一時ファイル＋rename の原子的置換である。

### validate での検証

`validate` は、宣言ファイル、ポリシー、設定
（`settings.json`）を検証する。宣言については次をエラーとする。

- 未知のフィールド
- identity のない宣言
- 同じ kind での identity の重複
- `profile` の未知のプロファイル名
- `deviation` の未知のポリシー ID と `enabled` の欠け
- `accepted` の `signal` の欠けと未知の signal

エラーは `ERROR: <内容>` の行で出し、終了コードは `1` になる。
エラーがなければ `Configuration is valid.` と出し、終了コードは `0`。
到達不能ポリシーは `WARNING: <内容>` として出すが、
終了コードには影響しない。
`-Json` では `Errors` / `Warnings` / `Valid` を持つ
オブジェクトを出す。

`declare` もマージ結果に同じ検証をかけてから書き込む。
検証に落ちれば宣言ファイルは変わらない。
