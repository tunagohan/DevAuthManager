# DevAuthManager

開発環境ごとの Basic 認証とログインフォーム自動入力を、マスターパスワードで暗号化した
認証情報とともに管理する Chrome 拡張機能（Manifest V3）。JSON でのインポート/エクスポートに対応。

## 開発

```bash
npm install
npm run typecheck   # tsc --noEmit
npm run lint        # eslint
npm test            # vitest
npm run build       # tsc -> dist/
```

## Chrome への読み込み

1. `npm run build`
2. `chrome://extensions` → デベロッパーモード ON → 「パッケージ化されていない拡張機能を読み込む」
3. このリポジトリのルートを選択（`manifest.json` が `dist/` を参照）

## インポート/エクスポート

Options ページ上部の **New / Import / Export / すべて保存** から操作する。
仕様・暗号化・競合判定・ロールバックの詳細は [docs/architecture.md](docs/architecture.md)、
ファイル形式は [schema/export-file.schema.json](schema/export-file.schema.json) を参照。

## セキュリティ要点

- 認証情報は AES-256-GCM（PBKDF2-SHA256 で導出した鍵）で暗号化して保存。平文は保存・出力・ログに出さない。
- 完全バックアップは暗号化済みのまま出力。設定のみは認証情報を完全に除外。
- インポートは信頼境界として検証し、prototype 汚染キー (`__proto__`/`prototype`/`constructor`) を拒否、
  許可フィールドのみを明示抽出する。
- host permission は出力せず、インポート後に再要求する。
