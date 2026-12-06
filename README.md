# ghsa-watch

自分の複数のリポジトリ（Ruby/Rails と npm）のロックファイルから、推移的依存を含むすべての依存を取り出し、脆弱性情報と照合して、Feedly のようにリポジトリ単位で未読・既読を管理するツールです。個人の PC で動かします。

- 状態: ベータ版（第1段階）。設計は [docs/design.md](docs/design.md) を参照してください
- 対応しているロックファイル: `Gemfile.lock`、`yarn.lock`（v1・v2 以降）、`pnpm-lock.yaml`、`package-lock.json`
- 脆弱性データ: OSV（GitHub Advisory Database 相当）の `RubyGems/all.zip`・`npm/all.zip`

第1段階でできること・まだできないこと:

| | 内容 |
|---|---|
| できる | 設定ファイルの読み込み、ロックファイルの取得（`github` 方式・`path` 方式）と解析、OSV との照合、エントリの作成と更新、CLI での閲覧（`list` / `show`）と既読管理（`read`） |
| まだできない | グローバル DB 未掲載の GHSA（`repo_only`）の検出、API の回数制限の管理、ブラウザ画面（`serve`）、AI 向けの `agent` / `triage` と Skill |

## ファイルの置き場所

設定ファイル、DB、キャッシュは、既定ではこのリポジトリの**外**に置きます。

| ファイル | 既定の場所 | 中身 |
|---|---|---|
| 設定ファイル | `~/.config/ghsa-watch/config.toml` | 監視対象のリポジトリ（private リポジトリの名前やローカルのパスを含む） |
| DB | `~/.local/share/ghsa-watch/ghsa-watch.sqlite` | 依存、advisory、エントリ、既読の状態。持ち運ぶときはこの 1 ファイルだけでよい |
| キャッシュ | `~/.cache/ghsa-watch/` | OSV の all.zip（npm は 200 MB 程度）。消しても次の `sync` で取り直す |

macOS でも `~/Library/Application Support` ではなく、上の場所を使います（`gh` や `mise` と同じ `~/.config`）。

リポジトリの外に置く理由は 2 つあります。

- 設定ファイルと DB には private リポジトリの名前が入るので、このリポジトリ（公開予定）に誤ってコミットしないようにするため
- AI エージェントなどから、別のディレクトリで `ghsa-watch` を実行しても同じ設定を使えるようにするため

### 置き場所を忘れたとき

```bash
ghsa-watch paths
```

実際のパスと、それがどの指定で決まったか（既定値、環境変数、フラグ）を表示します。設定ファイルが見つからないときのエラーにも、探した場所が出ます。

### 置き場所を変える

優先順位の高い順に、次の方法で変えられます。

1. フラグ: `--config <path>`、`--db <path>`
2. 環境変数: `GHSA_WATCH_CONFIG`、`GHSA_WATCH_DB`
3. 環境変数 `GHSA_WATCH_HOME`: 設定（`config.toml`）、DB（`ghsa-watch.sqlite`）、キャッシュ（`cache/`）をすべてこのディレクトリにまとめる
4. 環境変数 `XDG_CONFIG_HOME`、`XDG_DATA_HOME`、`XDG_CACHE_HOME`
5. 既定値（上の表）

`GHSA_WATCH_HOME` をこのリポジトリの中に向けることもできますが、その場合は `.gitignore` に入っていることを確認してから使ってください（`config.toml`、`*.sqlite`、`cache/` は `.gitignore` 済みです）。

## 使い方

### 1. ビルド

Go は mise で管理しています。

```bash
mise install
```

```bash
mise run build
```

`bin/ghsa-watch` ができます。`mise run test` でテストを実行できます。

### 2. 設定ファイルを作る

```bash
ghsa-watch init
```

できたファイル（`ghsa-watch paths` で場所を確認できます）を編集して、監視対象を書きます。

```toml
[[folder]]
name = "Rails"

  [[folder.repo]]
  github = "thinkAmi-sandbox/railroads_test_app"

  [[folder.repo]]
  github = "thinkAmi-sandbox/oidc_op_rp-sample"
  # manifests = ["rails_open_id_provider/Gemfile.lock"]  # 省略時は自動検出

  [[folder.repo]]
  path  = "~/src/my_private_app"
  name  = "my_private_app"
  ref   = "origin/main"   # 省略時は作業ツリーをそのまま読む
  fetch = true            # sync の前に git fetch する
```

- `github` 方式: GitHub API でデフォルトブランチの最新のロックファイルを取得します。トークンは `GH_TOKEN`、`GITHUB_TOKEN`、`gh auth token` の順に探します
- `path` 方式: ローカルの clone を読みます。`fetch = false` なら、どこにも通信しません
- ロックファイルは自動で探します。`node_modules` と `vendor` の中は除外します

### 3. 同期する

```bash
ghsa-watch sync
```

| オプション | 説明 |
|---|---|
| `--repo <name>` | 1 つのリポジトリだけ（表示名か `owner/repo`） |
| `--dry-run` | エントリを更新せず、変化だけ表示する |
| `--full` | キャッシュ（HEAD、ハッシュ、ETag）を無視して取り直す |
| `--offline` | 外部と通信せず、手元のデータで照合する |
| `--verbose` | 変化をすべて表示する（既定は 30 件まで） |

初回は OSV の all.zip をダウンロードするので 1 分ほどかかります。2 回目以降は、リポジトリの HEAD とロックファイルのハッシュ、all.zip の ETag が変わっていなければ取得を省略します。

### 4. 読む

```bash
ghsa-watch list                     # 未対応のエントリ（新しい順）
ghsa-watch list --unread --repo railroads_test_app
ghsa-watch list --all               # 解消済みと triage 済みも
ghsa-watch show 12                  # 詳細（--raw で advisory の生 JSON も）
ghsa-watch read 12 13               # 既読にする（--unread で未読に戻す）
ghsa-watch read --all --repo railroads_test_app
```

エントリは「リポジトリ × 脆弱性 × パッケージ」の組です。同じ GHSA が 2 つのリポジトリに該当する場合は別のエントリになり、既読も別々に管理します。

次の変化があると、エントリは未読に戻ります（[設計 §8.3](docs/design.md)）。

- 修正済みのバージョンに上げたのに、また該当するバージョンに戻った
- 深刻度が上がった
- advisory が取り下げられた

## 外部への通信

外部への HTTP 通信は `internal/httpc` に集め、接続先を許可リストで制限しています。

| 接続先 | 送る情報 |
|---|---|
| `api.github.com` | `github` 方式のリポジトリ名（ホスト元なので、普段の `gh` 操作と同じ） |
| `osv-vulnerabilities.storage.googleapis.com` | エコシステム名だけ（`RubyGems`、`npm`） |

private リポジトリの名前、ロックファイルのパス、フォルダ名は、GitHub 以外には送りません。`path` 方式の `fetch = true` では、普段の `git fetch` と同じくリモートに接続します。
