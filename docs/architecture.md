# DevAuthManager — アーキテクチャ

Chrome 拡張機能（Manifest V3）。環境ごとの Basic 認証とログインフォーム自動入力を、
マスターパスワードで暗号化した認証情報とともに管理する。本書は特に **JSON インポート/エクスポート**
の設計を記載する。

- 表示名 / 内部名: `DevAuthManager` / `dev-auth-manager`
- 依存ランタイム: なし（暗号化は Web Crypto、保存は `chrome.storage.local` のネイティブ機能）
- ビルド: `tsc` で ESM へコンパイル（バンドラなし）

## モジュール構成

| ファイル | 役割 |
|----------|------|
| `src/crypto.ts` | PBKDF2(SHA-256) 鍵導出、AES-GCM 暗号化/復号、verifier、再暗号化 |
| `src/storage.ts` | `chrome.storage.local` ラッパ（テスト用に差し替え可能なバックエンド）。保存後の整合性検証 |
| `src/exporter.ts` | 完全バックアップ / 設定のみのエクスポート組み立て、ファイル名生成 |
| `src/validation.ts` | インポート JSON の構造検証（信頼境界）。`src/sanitize.ts` が許可フィールド抽出と prototype 汚染防止 |
| `src/importer.ts` | プレビュー、競合検出、置換/統合の適用、再暗号化、ロールバック、結果集計 |
| `src/permissions.ts` | URL から必要 origin を抽出し、`chrome.permissions` で要求 |
| `src/background.ts` | Service worker。Basic 認証提供、ログインフォーム自動入力。鍵はメモリのみ |
| `src/ui/*` | Options ページ / Popup / ダウンロード補助 |
| `schema/export-file.schema.json` | エクスポートファイルの JSON Schema（`validation.ts` と同一契約のドキュメント） |

## エクスポートフォーマット

エンベロープ（`ExportFile`）:

```jsonc
{
  "format": "dev-auth-manager",
  "formatVersion": 1,
  "exportType": "full" | "settings-only",
  "appVersion": "0.1.0",
  "exportedAt": "<ISO 8601 / UTC>",
  "payload": { ... }
}
```

- **完全バックアップ (`full`)**: `payload = { schemaVersion, encryption, environments[] }`。
  `encryption = { salt, iterations, verifier }`。環境内の認証情報は `chrome.storage.local`
  に保存された **暗号化済み** の `EncryptedValue`（`{ iv, data }` いずれも base64）のまま出力する。**復号しない。**
- **設定のみ (`settings-only`)**: `payload = { schemaVersion, environments[] }`。
  環境名・URL・メモ・有効/無効・ログインパス・セレクター・自動送信・表示順・アカウントの id/label のみ。
  Basic 認証 ID/PW、ログインユーザー ID/PW、暗号化鍵情報は **含めない**。

ファイル名（ローカルタイム）:

```
dev-auth-manager-backup-YYYYMMDD-HHmmss.json     # 完全バックアップ
dev-auth-manager-settings-YYYYMMDD-HHmmss.json   # 設定のみ
```

## `formatVersion` と `schemaVersion` の違い

- **`formatVersion`** … エクスポート *エンベロープ*（`ExportFile` / `payload` の入れ物）の形。
  封筒の構造（フィールドの追加・意味変更）が変わったら上げる。
- **`schemaVersion`** … 保存される *データモデル*（`EnvironmentConfig`）の形。
  環境レコードの構造が変わったら上げる。

両者は独立に動く。例えば認証情報の暗号化方式を変えずに封筒へ新フィールドを足すなら
`formatVersion` だけ、環境レコードへ項目を足すなら `schemaVersion` だけ上がる。

### バージョン移行方針

- インポート時、`SUPPORTED_FORMAT_VERSIONS` / `SUPPORTED_SCHEMA_VERSIONS`（現状 `[1]`）に
  含まれない値は拒否する。
- 旧バージョンを受け入れる必要が生じたら、`validation.ts` に当該バージョン用の正規化
  （古い形 → 現行 `EnvironmentConfig`）を追加し、対応バージョン配列へ加える。エクスポートは常に最新版で書き出す。

## 暗号化済みバックアップの仕組み

- マスターパスワード → PBKDF2(SHA-256, salt, iterations) → AES-256-GCM 鍵。
- 鍵の正しさは `verifier`（既知平文を鍵で暗号化したもの）の復号成否で判定する。
- 認証情報は個別に AES-GCM 暗号化（毎回ランダム IV）。平文は保存・出力・ログのいずれにも出さない。
- 完全バックアップは `salt` / `iterations` / `verifier` を同梱するので、**バックアップ作成時の
  マスターパスワード** があれば別端末でも復号できる。鍵そのものは出力しない。

## 完全置換と統合の違い

- **すべて置き換える (`replace`)**: 現在の全環境を破棄し、インポート内容で置換。
  完全バックアップで置換した場合は **バックアップの `encryption` メタを採用** するため、
  以後のロック解除には *バックアップ作成時の* マスターパスワードが必要（現在のものと異なり得る）。
  認証情報は暗号化されたまま移すので再暗号化は不要。
- **現在の設定へ追加・統合する (`merge`)**: 現在の環境を残しつつ追加。
  完全バックアップの統合には「現在がロック解除済み」かつ「バックアップのマスターパスワード入力」かつ
  「正常に復号できる」ことが必要。

### 統合時の再暗号化方式

完全バックアップを統合する際の順序（`importer.ts: applyImport`）:

1. バックアップのマスターパスワードで `verifier` を検証し、バックアップ鍵を導出する（不一致なら中断）。
2. 各認証情報をバックアップ鍵で復号し、即座に現在の鍵で再暗号化する（`crypto.reEncrypt`）。
   復号済み平文は関数スコープ内で破棄し、変数へ保持しない。
3. 再暗号化済みの状態でのみ保存する。
4. インポート元のマスターパスワードは保存しない。

## 競合判定ルール

次のいずれかで競合とみなす（`importer.ts: detectConflicts`）:

- 環境 ID が同じ (`same-id`)
- 正規化後 URL が同じ (`same-url`) … `normalizeUrl`: scheme+host 小文字、既定ポート除去、クエリ/フラグメント除去、末尾スラッシュ除去
- origin とログインパスの組み合わせが同じ (`same-origin-and-login-path`)

環境ごとの解決方法: 既存維持 / 上書き / 複製（新 UUID。配下アカウント ID も再生成）/ インポートしない。
同一 origin に異なる Basic 認証が生じる場合はプレビューで警告し、ユーザーに選択させる。

## host permission をインポートできない理由

Chrome の host permission は **拡張機能とブラウザ間の権限状態** であり、ユーザー同意を伴う
ランタイム付与情報であってアプリのデータではない。JSON に書き出して別環境へ持ち込んでも、
その環境のブラウザがその origin を許可した事実にはならない（偽装・権限昇格になりかねない）。
したがってエクスポートには含めず、**インポート後に対象 origin を抽出してまとめて再要求** する。

権限を拒否された環境は削除せず保持し、Popup には表示するが、Basic 認証・フォーム自動入力は行わず
「サイトへのアクセス権がありません」と表示する。権限は Options ページから後で再要求できる。

## インポート失敗時のロールバック方針

「すべて置き換える」は可能な限り原子的に行う（`storage.saveAndVerify` + メモリ上スナップショット）:

1. JSON 解析 → 2. 構造検証 → 3. 暗号化データ検証 → 4. 一時的な新データ構築 →
5. 現設定のメモリ上バックアップ → 6. 保存 → 7. 再読込して整合性検証 → 8. 成功時のみ完了 →
9. 失敗時は元データへ戻す。

- 一部環境のみのエラー（壊れた個別認証情報など）は、その環境だけスキップし可能な範囲で取り込む（`failedCount` に計上）。
- 暗号化設定全体が不正、またはバックアップのパスワード不一致、または保存/整合性確認の致命的失敗時は、
  現在の設定を一切変更しない。

## エラー処理

`ImportValidationError` に集約し、メッセージへ認証情報を含めない。対象: JSON でない/サイズ超過/
構文崩れ/非対応 format・schema/必須欠落/不正 URL/暗号化データ破損/パスワード不一致/ロック中/
ID・URL・Basic 認証の競合/権限拒否/容量超過/保存失敗/整合性確認失敗/prototype 汚染キー。

## 対象外

複数端末間での *自動* 認証情報同期、クラウド自動バックアップ、Google Drive/Dropbox 同期、
定期自動エクスポート、外部サーバー送信、平文認証情報の出力、マスターパスワード忘失時の復旧、
他形式からのインポート、CSV エクスポート。
**手動の JSON エクスポート/インポートによる移行・バックアップは対象に含む。**
