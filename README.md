# PSNetRules

PSNetRules は、Windows ファイアウォールと NRPT（DNS Client の名前解決ポリシー）の現状を記録し、宣言した意図との差分だけを報告する pwsh 用 CLI である。目的は2つある。

- 意図しない通信許可の検出: 新しく現れた Inbound Allow など、確認すべき変化を要確認として出す。
- 棚卸しの手間削減: 既知のルール（inbox 系、capability 系など）は分類ポリシーと宣言で静かにし、変化がない日は報告がほぼ空になるようにする。

PSNetRules 自身は OS へ副作用のある操作をしない。書き換えるのは自分の設定ファイルだけであり、ルールの削除や変更は、提示されたコマンド文字列をユーザーが判断して手動で実行する。

仕様の詳細は `docs/spec.md`、report 出力・declare 入力・宣言ファイルの形式は `docs/report-and-declare-formats.md` に定める。

## 要件

- PowerShell 7（pwsh）。
- `capture` は管理者コンソールで実行する（フィルタ列挙と全ユーザー分のパッケージ一覧に管理者権限が要る）。それ以外のコマンドは通常コンソールでよい。
- 検証（`Invoke-Verification.ps1`）には Pester、PSScriptAnalyzer、PSComplexity、PSMutant と、markdownlint 用の `npx` が要る。

コマンドなしで実行すると全コマンドと主要オプションのヘルプを出し、終了コード0で終わる。不明なコマンドでもヘルプを出し、終了コード2で終わる。終了コードは 0=要確認なし、1=要確認あり、2=エラーである。

## ユースケースとワークフロー

### 初回導入: 現状を受け入れる

```powershell
.\PSNetRules.ps1 init             # 設定ディレクトリと空の宣言ファイルを作る
.\PSNetRules.ps1 capture          # 管理者コンソールで現在のルールを記録する
.\PSNetRules.ps1 report           # 要確認と要約を見る
pwsh -NoProfile -File .\PSNetRules.ps1 report -Json | pwsh -NoProfile -File .\PSNetRules.ps1 declare -WhatIf
pwsh -NoProfile -File .\PSNetRules.ps1 report -Json | pwsh -NoProfile -File .\PSNetRules.ps1 declare
.\PSNetRules.ps1 report           # 要確認が消えたことを確認する
```

`declare` は `report -Json` の出力全体を受け取り、各要確認項目の `Declaration`（現状を受け入れる宣言）を宣言ファイルへ取り込む。`Declaration` がない項目は飛ばし、1件もなければエラーになる。`-WhatIf` は書き込まずに、追加・置き換えの内容だけを表示する。受け入れたくない項目がある場合は、全体を渡さず、宣言オブジェクト1件またはその配列だけを標準入力か `-InputFile <path>` で渡す。

### 日常の棚卸し: 要確認だけ見る

```powershell
.\PSNetRules.ps1 capture          # 管理者コンソール
.\PSNetRules.ps1 report
```

変化がなければ要確認は空で、終了コードは0になる。要確認が出たら、各項目の `Declare:`（受け入れる宣言）と `Command:`（宣言どおりに OS 側を直すコマンド文字列）のどちらを取るか判断する。inbox 系の全フィールド照合は通常は自動判定され、`capture -Full` で強制できる。

### 意図しない許可の検出: inbound-allow への対処

新しく現れた Inbound Allow は `inbound-allow` として要確認に出る。Program=Any で特定ポートの Inbound Allow は、初出かどうかを問わず `any-program-specific-port-inbound-allow` として出る。初出かどうかは Detail に書かれる。まず素性を調べ、意図したものなら宣言で受け入れ、そうでなければ削除を検討する。強い側の `any-program-specific-port-inbound-allow` を受け入れれば `inbound-allow` も覆うが、逆は覆わない。

```powershell
.\PSNetRules.ps1 report
.\PSNetRules.ps1 explain -Name '<ルール名>'
.\PSNetRules.ps1 search -Match 'direction=Inbound,enabled=true'
```

`explain` はそのルールの分類、クラス定義と処分上書きの各条件の判定、異常チェック結果、記録上の初見・最終確認を、snapshot の capture 日時（`CapturedAt`）とあわせて JSON で出す。出力は snapshot 時点の内容であり、OS の現在の状態ではない。フィールドの詳細は `docs/spec.md` の explain の項に定める。受け入れる場合は初回導入と同じく `report -Json | declare` で取り込む。不要なルールは次のゴミ掃除の流れで、バックアップしてから削除コマンドを実行する。

### ゴミ掃除: garbage から削除まで

```powershell
.\PSNetRules.ps1 garbage          # 候補を理由・確信度・判断材料付きで見る
.\PSNetRules.ps1 backup -Garbage  # 削除前に候補をバックアップする
.\PSNetRules.ps1 garbage -Commands
```

`garbage -Commands` は `Remove-NetFirewallRule` のコマンド文字列を、各コマンドの直前に確信度・シグナル・Group などのコメント行と、行ごとにコメント化した理由を付けて出す。重複候補の理由は複数行で、削除候補と重複相手の名前・DisplayName・Group と、AppContainer Mappings の DisplayName（あれば）を対比できる形で出す。候補一覧でも理由は複数行でインデントして出す。バージョンで新旧を順序付けできない重複では、どれか1件を削除候補とは呼ばず、全インスタンスを候補一覧に出して同じ理由文で対比する。`garbage -Commands` ではグループにつき1ブロックだけ出し、全インスタンスの削除コマンドをコメント状態で並べるので、残す側を決めて削除する側の行だけコメントを外す。3件以上では、1件を残して残りの全行のコメントを外す。`garbage -Json` の各項目の `Command` にもコメント状態の全削除コマンドが入り、`-Match` で一部だけに絞ってもグループ全体の判断材料と全コマンドが残る。候補一覧の各項目には、理由の後に `Declare:` 行があり、`garbage -Json` の各項目にも同じ宣言が `Declaration` として入る。`garbage -Commands` には `Declare:` 行を混ぜない。accepted 済みの信号は候補一覧に出ず、`backup -Garbage` の対象にもならない。`backup -Garbage` は、accepted 済みでない全インスタンスを対象にする。内容を判断し、受け入れるものだけを管理者コンソールで手動実行する。PSNetRules は削除を実行しない。クラス定義の `garbage.deletion` が `reportOnly` のルールの信号（デフォルトでは inbox の `baseline-deviation`、`service-missing`）は候補一覧には出るが、削除コマンドには含まれない。`baseline-deviation` の `Declaration` は accepted 宣言ではなく逸脱宣言であり、逸脱宣言どおりの Enabled になっている場合は候補一覧に出ない。特定の信号だけを受け入れる場合は、例えば次のように `service-missing` だけを絞って一括で確認し、問題なければ `-WhatIf` を外して取り込む。

```powershell
pwsh -NoProfile -File .\PSNetRules.ps1 garbage -Json | ConvertFrom-Json | Where-Object { $_.Signal -eq 'service-missing' } | ForEach-Object { $_.Declaration } | ConvertTo-Json | pwsh -NoProfile -File .\PSNetRules.ps1 declare -WhatIf
```

削除後は `capture` と `report` を再実行して結果を確認する。

`backup` は対象指定がなければ0件をバックアップする。対象は `-Name <ルール名>`、`-TemplateKey <キー>`、`-Garbage`（削除コマンドを持つゴミ候補と、バージョンで新旧を順序付けできない重複の全インスタンス）、`-Match <述語>` で指定し、複数指定は和集合になる。

### ポリシー変更: 処分とクラスの変化を確認する

分類ポリシーは設定ディレクトリの `policies.json` に書く。ポリシーは `classDefinitions`（クラス定義）と `dispositionOverrides`（処分上書き）の2リストからなり、クラス定義がクラス・異常判定・identity（テンプレートキーの対象）・garbage（ゴミ検出の確認と削除候補かどうか）・summary（件数差分の対象）・デフォルト処分を決め、処分上書きが処分だけを上書きする。デフォルトの定義は同梱の `src/default-policies.json` が正本であり、最後に全体一致の `residual` 定義がある。デフォルトポリシーはコピーされず参照され、各リストでユーザーの項目が先に評価され、デフォルトは ID で無効化できる。ただし全体一致のクラス定義がなくなると `validate` でエラーになり、分類できないルールが出た場合は実行時にもエラーになる。変更したら、検証してから処分、クラス、または PolicyId が変わるルールを確認する。

```powershell
.\PSNetRules.ps1 validate
.\PSNetRules.ps1 policy
.\PSNetRules.ps1 report
```

`policy` は現在のポリシーを最新 capture へ適用したら処分、クラス、または PolicyId が変わるルールの一覧を出す。`-Json` で JSON 出力になる。

### ルール調査: explain と search

```powershell
.\PSNetRules.ps1 explain -Name '<ルール名>'
.\PSNetRules.ps1 search -Match 'direction=Inbound,program~Dropbox,enabled=true'
.\PSNetRules.ps1 search -Match 'class=capability' -Json
```

`search` の述語は `field=value`（等値）と `field~regex`（正規表現、name・group・owner・program・displayName・packageFamilyName・groupPackageName のみ）をカンマ区切りで AND する形である。真偽フィールドには `hasPackageFamilyName`・`hasGroupPackageName` も使える。同じ述語は `garbage -Match` と `backup -Match` でも使える。

## コマンド一覧

全コマンド共通で `-ConfigDir <path>` を受ける。

| コマンド | 主要オプション | 役割 |
| --- | --- | --- |
| `init` | `[-WhatIf]` | 設定ディレクトリと空の宣言ファイルを作る |
| `capture` | `[-Full] [-WhatIf]` | 管理者コンソールで現状を記録する |
| `report` | `[-Json]` | 要確認（Attention）と要約（Summary）を出す |
| `garbage` | `[-Match <述語>] [-Commands] [-Json]` | ゴミ候補を理由と確信度付きで出す |
| `explain` | `-Name <ルール名>` | 1ルールの分類と判定を JSON で出す |
| `validate` | `[-Json]` | 設定・ポリシー・宣言を検証する |
| `policy` | `[-Json]` | 処分、クラス、または PolicyId が変わるルールの一覧を出す |
| `backup` | `[-Name <ルール名>] [-TemplateKey <キー>] [-Garbage] [-Match <述語>] [-WhatIf]` | 対象ルールの全情報をバックアップする |
| `search` | `[-Match <述語>] [-Json]` | 述語でルールを検索する |
| `declare` | `[-InputFile <path>] [-WhatIf]` | 宣言 JSON を宣言ファイルへマージする |

`-WhatIf` は自分のファイルを変更する操作（init、capture、backup、declare）にだけ付ける。`-Json` を持つコマンドは JSON 出力に切り替え、explain は常時 JSON 出力である。コマンドに関係ないオプションを指定するとエラーになる。

## 設定ディレクトリ

設定ディレクトリは、`-ConfigDir` の指定、`XDG_CONFIG_HOME` 配下の `PSNetRules`、`%APPDATA%` 配下の `PSNetRules` の順で決まる。相対パスの環境変数は無視される。宣言はマシン固有のものであるため、設定ディレクトリもマシンごとに持つ。

| ファイル | 内容 |
| --- | --- |
| `declarations.json` | 宣言ファイル（下記） |
| `policies.json` | ユーザーポリシーと、無効化するデフォルトポリシーの ID |
| `settings.json` | 任意設定（記録 compaction の閾値、バックアップ保持、フルチェック間隔） |
| `snapshot.json` | 最新 capture の全フィールド記録 |
| `records.jsonl` | capture の追記記録（初見・最終確認の導出元） |
| `backups/` | `backup` の出力先 |

`report`、`garbage`、`explain`、`search`、`backup`、`policy` は snapshot だけを見て動き、OS へ問い合わせない。

## 宣言ファイル

`declarations.json` は `deviations`、`accepted`、`profiles`、`nrpt`、`dynamicKeywords` の5セクションからなり、各セクションは宣言オブジェクトの配列である。種別は次のとおりである。

- `deviation`: inbox 系ルールの Enabled が基準値と違うことの宣言。identity はルール名。
- `accepted`: テンプレートと信号の組で現状を受け入れる宣言。identity はテンプレートキーと `signal` の組で、`signal` は必須である。
- `profile`: ファイアウォールプロファイルの宣言集合。identity はプロファイル名。
- `nrpt`: NRPT ルールの宣言集合。identity は namespace 集合。
- `dynamicKeyword`: Dynamic Keyword の宣言集合。identity はキーワード。

宣言は `declare` で取り込むか、手編集する。手編集後は `validate` で検証する。宣言の削除は手編集で行い、実体がなくなった宣言は report で孤立として報告されるが自動削除はされない。各 kind のフィールド、identity、手編集時の注意、validate の検証内容は `docs/report-and-declare-formats.md` に定める。

## 構成

公開モジュールは `src/PSNetRules.psm1` だけであり、外部へ公開するのは `Invoke-NRCommand` だけである。Config・Policy等の内部部品は `src/PSNetRules.*.ps1` としてルートモジュールがdot-sourceし、内部部品同士のimportやグローバル公開はしない。

## 検証方法

```powershell
# 全検証（ミューテーションテスト含む）
pwsh -NoProfile -File ./Invoke-Verification.ps1

# 反復用: 変更分に影響するミューテーションシャードだけ実行する
pwsh -NoProfile -File ./Invoke-Verification.ps1 -ChangedMutationOnly

# ミューテーションを省いた速い確認
pwsh -NoProfile -File ./Invoke-Verification.ps1 -SkipMutation

# 全PowerShellファイルの整形（設定は FormatterSettings.psd1）
pwsh -NoProfile -File ./Format-Code.ps1
```

全検証は PSScriptAnalyzer（`PSNetRules.PSScriptAnalyzer.ps1` を実行し、ルートと `contract-tests/` で0件）、フォーマットチェック（全PowerShellファイルが `Invoke-Formatter` の正規形であること）、PSComplexity（`PSNetRules.PSComplexity.ps1` を実行し、上限15）、markdownlint（README と仕様文書、設定は `.markdownlint.yaml`）、Pester スイート（カバレッジ99%）、`Measure-Performance.ps1` のスモーク実行（合成4件）、同じパスの古いモジュールが残ったセッションで `Measure-Performance.ps1` と `PSNetRules.ps1` の `init`／`validate` を実行する確認、全ミューテーションシャード（1シャード150件以内、break 100）、予算ゲート（製品コード2,500行以内、全体20分以内）を実行し、失敗したゲートがあっても最後まで実行して要約を出す。変更分モードで実行されなかったシャードは Skipped と表示され、合格としては扱われない。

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

実機確認は別に用意されている。`contract-tests/Invoke-RealMachineCheck.ps1` を管理者と通常ユーザーで1回ずつ実行すると、契約テスト、単体テスト、全コマンドの実行を一時設定ディレクトリに対して行い、結果をテキストファイルへ出す。実設定ディレクトリには触れず、OS の状態も変えない。

## 文書

- `docs/spec.md`: 仕様書。分類、ポリシー、宣言、ゴミ検出、予算、コマンド体系を定める。
- `docs/report-and-declare-formats.md`: report 出力形式、declare 入力形式、`declarations.json` の仕様。
- `docs/windows-firewall-rule-model.md`: Windows Firewall Rule の構造と通信判定の概念モデル。
