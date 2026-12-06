# CLAUDE.md

ghsa-watch: 自分のリポジトリ（Ruby/Rails と npm）のロックファイルから推移的依存を含む全依存を取り出し、脆弱性情報と照合して、リポジトリ単位で未読・既読を管理する CLI。個人の PC で動かす。

## 前提

- 設計は [docs/design.md](docs/design.md) が唯一の前提。決定事項と、採らなかった案とその理由（§17）はここにある。設計と違う実装にするときは、先にユーザーに確認し、決まったら設計ドキュメントも更新する
- 段階的に実装している。いまの段階の範囲は [README.md](README.md) の「第3段階でできること・まだできないこと」を見る
- 実装上の補足（osv-scalibr の使い方、スキーマに追加した列、回数制限の扱いなど）は design.md の §9、§10、§18.1 にある。画面（serve）の実装は §12.5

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
./bin/ghsa-watch sync      # 初回は npm の all.zip（約 220 MB）の取得と依存先リポジトリの特定で 3 分ほどかかる
./bin/ghsa-watch list
./bin/ghsa-watch status    # GitHub API の残り回数、未処理の件数、最終 sync
./bin/ghsa-watch serve     # http://127.0.0.1:8765/ の画面（--open でブラウザを開く）
./bin/ghsa-watch agent summary
```

- 初回の sync は GitHub API を数百回使う（README の 2 リポジトリで約 700 回）。2 回目以降はほぼ 304 で、回数をほとんど消費しない
- 回数制限で止まる動きを試すときは、`config.toml` の `reserve` を残り回数より大きくする
- 画面のテンプレートと静的ファイルは `embed` で埋め込んでいるので、変えたらビルドし直して serve を起動し直す
- 終わったら一時ディレクトリを消す

## 守ること

- **外部への HTTP 通信は必ず `internal/httpc` を通す**。接続先は許可リストで制限し、回数制限（`internal/ratelimit`）もここで確かめている。新しい接続先は設計に沿って許可リストに足し、テストも足す
- **private リポジトリの名前、ロックファイルのパス、フォルダ名を GitHub 以外に送らない**（design.md §11）。`internal/syncer/syncer_test.go` で、GitHub 以外へのリクエストにこれらと、private なパッケージの名前、自分が使っているバージョンが含まれないことを確かめている。第三者への問い合わせを足すときは、このテストを広げる
- **第三者（deps.dev、rubygems.org、npm registry）への問い合わせ関数は `pubpkg.Name` だけを受け取る**（design.md §11.2 の 2）。`pubpkg.New` を呼んでよいのは `internal/store` だけで、`internal/pubpkg` のテストで確かめている。公開パッケージは `store.PublicPackages` から受け取る
- **serve の画面と `agent` / `triage` は外部と通信しない**。htmx などは同梱して `embed` で配り、CDN から読み込まない（入手元と SHA-256 は `internal/web/static/README.md`）。状態を変える要求は `HX-Request` などで同じオリジンからに限り、`Host` も確かめている（`internal/web` の `TestGuards`）。状態を変える経路を足すときは `mutating` を通す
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
| `internal/advisory/` | OSV の all.zip の取り込み、リポジトリ advisory の取得と `repo_only` の判定 |
| `internal/resolve/` | パッケージから依存先リポジトリ（GitHub）を特定する |
| `internal/pubpkg/` | 「公開レジストリのパッケージ名」の型（design.md §11.2 の 2） |
| `internal/match/` | 照合とエントリの更新（design.md §8.3 の規則）、リポジトリ advisory の影響範囲の解析 |
| `internal/syncer/` | sync の処理フロー（design.md §7） |
| `internal/httpc/` | 外部通信の一元化（許可リスト、ETag、回数制限の確認） |
| `internal/ratelimit/` | 接続先ごとの回数制限（design.md §10） |
| `internal/store/` | SQLite のスキーマ、マイグレーション、クエリ。画面と `agent` は同じクエリを使う |
| `internal/store/storetest/` | テスト用の DB とエントリの seed |
| `internal/web/` | `serve` の画面（design.md §12）。テンプレートと静的ファイル（同梱の htmx を含む）は `templates/`、`static/` |
| `internal/agentout/` | `agent summary / list / show` の出力の整形（Markdown / JSON。design.md §13.2） |
| `internal/osvtest/` | テスト用の OSV レコードと all.zip |
| `skills/ghsa-triage/` | AI エージェント向けの Skill（design.md §13） |

## git

- `main` に直接コミットしない。作業内容に応じたブランチを切る
- コミットは `thinkami-git-commit` スキルの規約に従う
