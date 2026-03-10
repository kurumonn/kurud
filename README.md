# word-kurud-secure

ランサムウェア耐性を意識したローカル文書保存の最小プロジェクトです。  
目的は「平文で保存しない」「世代スナップショットから復旧できる」を分離して実装することです。

## 機能

- 文書本文を `Fernet` で暗号化して保存
- 保存ごとに世代スナップショットを作成
- スナップショットをハッシュチェーン化して改ざん検知
- 任意世代の復旧（復号 + 整合性チェック）
- CLI で作成 / 保存 / 一覧 / 検証 / 復旧

## セットアップ

```bash
cd /home/kurumonn/word-kurud-secure
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## 使い方

```bash
python -m kurud_secure.cli init
python -m kurud_secure.cli create --doc-key sample --title "運用手順"
python -m kurud_secure.cli save --doc-key sample --content "v1 content" --summary "初版"
python -m kurud_secure.cli save --doc-key sample --content "v2 content" --summary "更新"
python -m kurud_secure.cli list --doc-key sample
python -m kurud_secure.cli verify --doc-key sample
python -m kurud_secure.cli recover --doc-key sample --snapshot 1
```

## 保存先

- デフォルト: `~/.kurud_secure_store`
- 変更する場合: `KURUD_SECURE_HOME` 環境変数

## 鍵

- `KURUD_MASTER_KEY` があればそれを使用
- なければローカルストア初期化時に `master.key` を生成
- 復旧時は指定世代までのチェーン検証に成功した場合のみ復元

## ライセンス

MIT License を採用しています。  
詳細は [LICENSE](LICENSE) を参照してください。
