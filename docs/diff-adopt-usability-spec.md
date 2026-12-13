# diff 表示と adopt 一括操作の使い勝手改善仕様

`diff` の出力の読みにくさと、`Missing` / `Modified` を簡易に adopt する手段がない問題を解消する仕様。課題は次の3点である。

- 識別子（Name）の境界が分かりにくい。Name 自体に ` - ` が含まれ、DisplayName が連結表示されるため、どこまでが Name なのか特定しにくい。
- フィールド変更の矢印が逆に見える。現行は snapshot（現在の Windows）→ desired の向き（generate で適用する方向）だが、出力に方向の表示がない。
- `Modified` は `adopt -Update -Name` の個別指定が必須で、長い Name の指定が苦痛である。`Missing` には「消えたことを受け入れる」操作がなく、`unmanage` で代用すると除外リストに `ExcludedMissing` として残り続ける。

本仕様はレビュー済みであり、細部の既定値は本文の記述どおりとする。

## 1. 識別子の引用表示

- ユーザー向け表示で Name・DisplayName・Group・Program・Package・Service などの文字列値を出す場合は、単一引用符で囲む。値に含まれる単一引用符は `''` にエスケープする。これは PowerShell の文字列リテラル形式であり、表示された Name をそのまま `-Name '...'` にコピー＆ペーストできる。
- DisplayName の連結表示（`Name - DisplayName`）は廃止する。DisplayName が空でなく Name と異なる場合だけ、`DisplayName: '...'` のラベル付き別行として表示する。表示順は DisplayName、Group、Program、Package、Service の順とする。
- 適用範囲は表示出力全般とする。
  - `diff` の分類項目（Name、Rename の旧 Name・新 Name、上記の付随フィールド）
  - `diff` の Other managed resources のキー
  - `search` の結果項目（Name、DisplayName、Program）
  - `adopt` / `unmanage` のプレビュー（Name、Rename の旧 Name・新 Name、NRPT の id と DisplayName）
- エラーメッセージ中の Name は現行どおり単一引用符で囲む（変更しない）。

```text
  [Missing] 'HNS Container Networking - DNS (UDP-In) - 790E58B4-7939-4434-9358-89AE7DDBE87F - 0' (SystemDefaults: Unavailable)
      DisplayName: 'HNS Container Networking - DNS (UDP-In)'
  [Rename] 'Old-Name' -> 'New-Name' (SystemDefaults: NotEvaluated)
```

## 2. diff の向き

- `diff` 全体の視点を desired（基準）→ snapshot（最新 capture で観測された現在）に統一する。adopt で承認する変更は「desired ファイルがどう書き換わるか」であり、この向きが判断に一致するためである。
- 出力の先頭に凡例を1行表示する。`-Status` フィルタ指定時も表示する。

```text
Diff direction: desired -> snapshot
```

- `Modified` のフィールド変更行は desired の値 → snapshot の値の順に表示する。値の表現（JSON コンパクト形式）は現行どおりとする。

```text
  [Modified] '...' (SystemDefaults: ...)
      rule.Group: "@{Microsoft.BingSearch_1.2.162.0_x64__8wekyb3d8bbwe?ms-resource://Microsoft.BingSearch/Resources/PackageDisplayName}" -> "@{Microsoft.BingSearch_1.2.177.0_x64__8wekyb3d8bbwe?ms-resource://Microsoft.BingSearch/Resources/PackageDisplayName}"
```

- Other managed resources（プロファイル、Dynamic Keyword Address、NRPT ルール）も同じ向きにする。
  - `+` は snapshot にのみ存在するもの（`(OnlyInSnapshot)`）
  - `-` は desired にのみ存在するもの（`(OnlyInDesired)`）
  - `~` は両方に存在して内容が異なるもの（`(Update)`）。フィールド変更行は desired → snapshot の順とする。
- Rename の矢印（旧 Name → 新 Name）の意味は現行どおりとする。
- `generate` の内部計算と生成スクリプトは変更しない。本節は `diff` の表示のみを対象とする。

## 3. CLI

```powershell
.\PSNetRules.ps1 adopt -Update [-Name <name> ...] [-WhatIf]
.\PSNetRules.ps1 adopt -Missing [-Name <name> ...] [-WhatIf]
```

- `adopt -Update` の `-Name` を省略可能にする。省略時は `Modified` 全件を一括で更新する。指定時は現行どおり個別に更新する（`DeletePending` の復活を含む）。
- `-Missing` スイッチを adopt 専用として追加する。`Missing` ルールについて「Windows から消えたことを受け入れ、desired から除去する」操作である。`-Name` 省略時は `Missing` 全件、指定時はその個別ルールが対象になる。
- `-Missing` は `-New` / `-Update` / `-Rename` / `-Nrpt` と併用できない。adopt 以外のコマンドで指定した場合はエラーにする。
- NRPT の `adopt -Nrpt -Update` は現行どおり `-Name` 必須とする（一括取り込みしない既存方針を維持する）。
- `-WhatIf` / `-Confirm` は既存の adopt と同様に機能する。

## 4. 選択と検証

### 一括 -Update

- 対象は分類が `Modified` のルールのみとする。`DeletePending` は「desired から削除した」という明示の意思表示であるため、一括では復活させない。`InSync` / `NewCandidate` / `Rename` も対象に含めない。
- 対象が0件の場合は `No Modified rules to update.` と表示し、ファイル変更もバックアップ作成も行わない。

### -Missing

- 対象は分類が `Missing` のルールのみとする。Rename 検出済みのペアは `Missing` 分類に入らないため巻き込まれない。曖昧な置換（対応が一意でない `Missing` と `NewCandidate`）は、`adopt -Missing` と `adopt -New` の2手で処理する。
- `-Name` 指定時は、各 Name が `Missing` であることを検証する。`Missing` でない場合は実際の分類を示してエラーにする。同一 Name の重複指定は1回として扱う。
- 対象が0件の場合は `No Missing rules to remove.` と表示し、ファイル変更もバックアップ作成も行わない。
- 書き込み前に全対象を検証し、1件でも不正なら何も変更しない。

## 5. 書き込みとプレビュー

### 一括 -Update

- プレビューは `Rules to update: N` に続けて、対象ルールごとに引用符付き Name、付随フィールド（DisplayName / Group / Program / Package / Service）、フィールド変更行（desired → snapshot）を表示する。`-Name` 指定の個別 `-Update` でも、対象が `Modified` の場合は同じくフィールド変更行を表示する。
- 書き込みは既存の個別 `-Update` と同じ経路とする（desired のレコードを snapshot のレコードで置換、desired と state のバックアップを `pre-adopt` サフィックスで作成、書き込み前に desired 全体を検証）。
- 完了時は現行どおり `Updated N Firewall rules.` を出力する。

### -Missing

- プレビューは `Rules to remove from desired state: N` に続けて、対象ルールごとに引用符付き Name と、desired 側レコードの付随フィールド（DisplayName / Group / Program / Package / Service）を表示する。
- desired ファイルの `firewallRules` から対象レコードを除去し、state ファイルの `managedFirewallRules` から対象 Name を除去する。除外リスト（`excludedFirewallRules`）には追加しない。これが `unmanage` との違いである。
- desired と state の両ファイルを `pre-adopt` サフィックスでバックアップし、書き込み前に desired 全体を検証する。
- 完了時は `Removed N Firewall rules from desired state.` を出力する。

## 6. diff 末尾の次の一手表示

- `diff` の末尾に、一括 adopt の対象が存在する場合だけ、対応するコマンドを提示する。件数は表示対象（`-Status` フィルタ適用後）の分類件数に基づく。

```text
Next steps:
  .\PSNetRules.ps1 adopt -New -WhatIf (NewCandidate: 3)
  .\PSNetRules.ps1 adopt -Update -WhatIf (Modified: 2)
  .\PSNetRules.ps1 adopt -Rename -WhatIf (Rename: 1)
  .\PSNetRules.ps1 adopt -Missing -WhatIf (Missing: 4)
```

## 7. 互換性

- `adopt -Update` の `-Name` 省略は現行ではエラーであり、本仕様で一括更新として有効になる（意図的な仕様変更）。
- `diff` / `search` / プレビューの出力形式が変わる。これらの出力を機械的に解析する利用は想定しない。
- ヘルプ（`PSNetRules.ps1` のコメントベースヘルプ）と README を本仕様に合わせて更新する。

## 8. テスト

- adopt は snapshot と desired / state ファイルだけを読み書きし、Windows の状態を変更しないため、単体テストで全経路を検証する（契約・統合テストの追加対象はない）。
- 検証項目:
  - 引用表示: Name に ` - ` や単一引用符を含むルールの diff / search / プレビュー表示、DisplayName の別行表示と同値時の非表示、Rename の両側の引用、Other managed resources のキーの引用。
  - 向き: `Modified` のフィールド変更行が desired → snapshot の順であること、Other managed resources の `+` / `-` / `~` と `(OnlyInSnapshot)` / `(OnlyInDesired)` / `(Update)`、凡例行の表示。
  - 一括 `-Update`: `Modified` 全件の更新、`DeletePending` / `InSync` / `NewCandidate` / `Rename` が対象外であること、0件時の無変更、プレビューのフィールド変更行、`-WhatIf` でファイルが変わらないこと。
  - `-Missing`: 全件除去と個別除去、desired と state の両方から消えること、除外リストに追加されないこと、Rename ペアを巻き込まないこと、`Missing` でない Name 指定のエラー、併用エラー、0件時の無変更、`-WhatIf` でファイルが変わらないこと。
  - 次の一手表示: 対象がある分類だけが表示されること、対象がない場合は表示されないこと。

## 9. 範囲外

- 部分一致による個別選択（`-NamePattern` 等）は今回は導入しない。一括操作と引用符付き Name のコピー＆ペーストで様子を見る。
- NRPT の一括 adopt は導入しない。
- `DeleteComplete` / `ExcludedMissing` の掃除操作は導入しない。
