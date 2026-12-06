# CLAUDE.md

ghsa-watch: 自分のリポジトリ（Ruby/Rails と npm）のロックファイルから推移的依存を含む全依存を取り出し、脆弱性情報と照合して、リポジトリ単位で未読・既読を管理する CLI。個人の PC で動かす。

## 前提

- 設計は [docs/design.md](docs/design.md) が唯一の前提。決定事項と、採らなかった案とその理由（§17）はここにある。設計と違う実装にするときは、先にユーザーに確認し、決まったら設計ドキュメントも更新する
- 段階的に実装している。いまの段階の範囲は [README.md](README.md) の「第1段階でできること・まだできないこと」を見る
- 実装上の補足（osv-scalibr の使い方、スキーマに追加した列など）は design.md の §9 と §18.1 にある

## コマンド

Go は mise で管理している。`mise.toml` で `GOTOOLCHAIN=local` を設定しているので、`go` は `mise exec -- go ...` かシェル連携経由で使う。

```bash
mise run build    # bin/ghsa-watch を作る
mise run test     # go test ./...
mise exec -- go vet ./...
mise exec -- gofmt -l .
```

## 動作確認

実際の置き場所（`~/.config/ghsa-watch` など）を汚さないよう、`GHSA_WATCH_HOME` を一時ディレクトリに向けて試す。

```bash
export GHSA_WATCH_HOME=$(mktemp -d)
./bin/ghsa-watch init      # できた config.toml に監視対象を書く
./bin/ghsa-watch sync      # 初回は npm の all.zip（約 220 MB）を取得するので 1 分ほどかかる
./bin/ghsa-watch list
```

終わったら一時ディレクトリを消す。

## 守ること

- **外部への HTTP 通信は必ず `internal/httpc` を通す**。接続先は許可リストで制限している。新しい接続先は設計に沿って許可リストに足し、テストも足す
- **private リポジトリの名前、ロックファイルのパス、フォルダ名を GitHub 以外に送らない**（design.md §11）。`internal/syncer/syncer_test.go` で、GitHub 以外へのリクエストにこれらが含まれないことを確かめている。第三者への問い合わせを足すときは、このテストを広げる
- osv-scalibr は `go.mod` でバージョンを固定している。`@latest` にしない。更新するときはまとめて行い、全テストを通す
- osv-scalibr の `vulnmatch/osvdev`（osv.dev API での照合）は使わない
- スキーマを変えるときは、`internal/store/migrations/` に番号付きの SQL ファイルを足す。適用済みのファイルは書き換えない
- 設定ファイル、DB、キャッシュはリポジトリの外に置く（private リポジトリ名を含むため）。テストやドキュメントに、手元の実パスやユーザー名を書かない

## コードの場所

| ディレクトリ | 役割 |
|---|---|
| `cmd/ghsa-watch/` | main とサブコマンド |
| `internal/config/` | 設定ファイル（TOML）と、置き場所の決定 |
| `internal/source/` | `github` 方式・`path` 方式でのロックファイル取得 |
| `internal/inventory/` | osv-scalibr の extractor での解析 |
| `internal/advisory/` | OSV の all.zip の取り込み |
| `internal/match/` | 照合とエントリの更新（design.md §8.3 の規則） |
| `internal/syncer/` | sync の処理フロー（design.md §7） |
| `internal/httpc/` | 外部通信の一元化（許可リスト、ETag） |
| `internal/store/` | SQLite のスキーマ、マイグレーション、クエリ |
| `internal/osvtest/` | テスト用の OSV レコードと all.zip |

## git

- `main` に直接コミットしない。作業内容に応じたブランチを切る
- コミットは `thinkami-git-commit` スキルの規約に従う
