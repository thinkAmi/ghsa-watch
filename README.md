# ghsa-watch

自分の複数のリポジトリ（Ruby/Rails と npm）のロックファイルから、推移的依存を含むすべての依存を取り出し、脆弱性情報と照合して、Feedly のようにリポジトリ単位で未読・既読を管理するツールです。個人の PC で動かします。

- 状態: ベータ版（第3段階。MVP の範囲を実装済み）。設計は [docs/design.md](docs/design.md) を参照してください
- 対応しているロックファイル: `Gemfile.lock`、`yarn.lock`（v1・v2 以降）、`pnpm-lock.yaml`、`package-lock.json`
- 脆弱性データ: OSV（GitHub Advisory Database 相当）の `RubyGems/all.zip`・`npm/all.zip` と、依存先リポジトリの GitHub security advisory

第3段階でできること・まだできないこと:

| | 内容 |
|---|---|
| できる | 設定ファイルの読み込み、ロックファイルの取得（`github` 方式・`path` 方式）と解析、OSV との照合、エントリの作成と更新、CLI での閲覧（`list` / `show`）と既読管理（`read`）、依存先リポジトリの特定、リポジトリ advisory の取得とグローバル DB 未掲載の GHSA（`repo_only`）の検出、API の回数制限の管理（`status`）、sync の一部だけの実行（`inventory` / `fetch` / `match`）、ブラウザ画面（`serve`）、AI 向けの `agent` / `triage` と Skill |
| まだできない | 依存経路の表示、Ruby の development / test グループの判定（[設計 §2.2](docs/design.md) の次の段階） |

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

- `github` 方式: GitHub API でデフォルトブランチの最新のロックファイルを取得します。トークンは `GH_TOKEN`、`GITHUB_TOKEN`、`gh auth token` の順に探します（依存先リポジトリの advisory の取得にも使います）
- `path` 方式: ローカルの clone を読みます。`fetch = false` なら、どこにも通信しません
- ロックファイルは自動で探します。`node_modules` と `vendor` の中は除外します

### 3. 同期する

```bash
ghsa-watch sync
```

| オプション | 説明 |
|---|---|
| `--repo <name>` | 1 つのリポジトリだけ（表示名か `owner/repo`）。絞るのは棚卸しと照合だけで、脆弱性データの取得は共通 |
| `--dry-run` | エントリを更新せず、変化だけ表示する |
| `--full` | キャッシュ（HEAD、ハッシュ、ETag、依存先リポジトリ）を無視して取り直す |
| `--offline` | 外部と通信せず、手元のデータで照合する |
| `--verbose` | 変化をすべて表示する（既定は 30 件まで） |

sync は次の順に処理します。

1. 依存の棚卸し（ロックファイルの解析）
2. OSV の all.zip の取得と取り込み
3. 依存先リポジトリの特定（公開レジストリのパッケージだけ。結果は 30 日使う）
4. 依存先リポジトリの advisory の取得（`GET /repos/{owner}/{repo}/security-advisories`）。GHSA ID が OSV にないものは `repo_only`（グローバル DB 未掲載）になる。OSV に見つからないものだけ、GitHub のグローバル DB（`GET /advisories/{ghsa_id}`）でも確かめる（別のエコシステムにだけ載っているものがあるため）
5. 照合とエントリの更新

初回は OSV の all.zip のダウンロードと、依存先リポジトリの特定に数分かかります。2 回目以降は、リポジトリの HEAD とロックファイルのハッシュ、all.zip と advisory の ETag が変わっていなければ取得を省略します（GitHub API の 304 は回数制限を消費しません）。

一部だけを実行することもできます。

```bash
ghsa-watch inventory   # 1 だけ
ghsa-watch fetch       # 2〜4 だけ
ghsa-watch match       # 5 だけ（通信しない）
```

### GitHub API の回数制限

sync の前に `GET /rate_limit`（回数を消費しない）で残り回数を確かめ、`reserve`（既定 500 回。`gh` など同じトークンを使うツールのために残す分）を下回りそうなら、GitHub への問い合わせを止めます。止まったときはリセット時刻を記録し、その時刻までは何度 sync しても GitHub API を呼びません（照合は動きます）。1 回の sync で使う回数は `max_requests_per_sync`（既定 2,000 回）までです。

途中で止まった依存先リポジトリは、次の sync で続きから処理します。状態は `status` で確認できます。

```bash
ghsa-watch status                # 残り回数、未処理の件数、最終 sync
ghsa-watch status --unresolved   # 依存先リポジトリを特定できていない（未調査の）パッケージ
ghsa-watch status --errors       # advisory を取得できなかった依存先リポジトリ
```

### 4. 読む

```bash
ghsa-watch list                     # 未対応のエントリ（新しい順）
ghsa-watch list --unread --repo railroads_test_app
ghsa-watch list --all               # 解消済みと triage 済みも
ghsa-watch list --kind repo_only    # グローバル DB 未掲載のものだけ
ghsa-watch show 12                  # 詳細（--raw で advisory の生 JSON も）
ghsa-watch read 12 13               # 既読にする（--unread で未読に戻す）
ghsa-watch read --all --repo railroads_test_app
```

エントリは「リポジトリ × 脆弱性 × パッケージ」の組です。同じ GHSA が 2 つのリポジトリに該当する場合は別のエントリになり、既読も別々に管理します。

次の変化があると、エントリは未読に戻ります（[設計 §8.3](docs/design.md)）。

- グローバル DB 未掲載（`repo_only`）だったものが、グローバル DB に掲載された
- 修正済みのバージョンに上げたのに、また該当するバージョンに戻った
- 深刻度が上がった
- advisory が取り下げられた

### 5. ブラウザで読む

```bash
ghsa-watch serve --open
```

`http://127.0.0.1:8765/` で画面を開きます（`127.0.0.1` だけで待ち受けます。ポートは `--port` で変えられ、`--port 0` なら空いているポートを使います）。終了は Ctrl+C です。

- 左: フォルダとリポジトリのツリーと未読数（未対応かつ未読の数）、同期ボタン、GitHub API の残り回数。未読に DB 未掲載（`repo_only`）が含まれるときは、その件数を黄色で並べます
- 中央: エントリの一覧。既定は未対応のものだけで、「すべて」で解消済みと triage 済み（影響なし・対応しない）も表示します。「DB 未掲載のみ」で、グローバル DB 未掲載のものだけに絞れます（フォルダ・リポジトリの選択と組み合わせられます）。「すべて既読」は、表示中の範囲だけを既読にします
- 右: 詳細（影響範囲、修正済みバージョン、場所、本文、イベント）。詳細を開くと既読になります。triage は画面では記録せず、CLI で記録したものがあるときだけ表示します。`j` / `k` で前後のエントリに移動できます

同期ボタンは、serve のプロセスの中で `sync` を実行します。CLI の `sync` と同じロックファイルを使うので、どちらかが実行中ならもう一方は始まらず、画面には「同期中」と出ます。CLI で実行した `sync` が終わったときも、画面の表示を更新します。

画面は外部と通信しません（htmx も同梱しています）。advisory のページへのリンクを開くときも、画面の URL（リポジトリ名を含む）は送りません（`Referrer-Policy: no-referrer`）。

### 6. AI エージェントから使う

AI エージェント向けに、トークンを段階的に使う CLI を用意しています（MCP サーバーは使いません。[設計 §13](docs/design.md)）。

```bash
ghsa-watch agent summary                              # 未読数をフォルダ・リポジトリ・種類別に数行で
ghsa-watch agent list --unread --kind repo_only       # 1 件 1 行（--untriaged、--repo、--folder、--all、--limit）
ghsa-watch agent show 12                              # 詳細（--raw で advisory の生 JSON も）
ghsa-watch triage set 12 --status not_affected --note "該当機能を使っていない" --by agent
ghsa-watch triage clear 12
```

- どれも `--format md`（既定）と `--format json` に対応しています
- triage の状態は `investigating`（調査中）、`affected`（影響あり）、`not_affected`（影響なし）、`wont_fix`（対応しない）です。`--by` の既定は `human` です。`--note` を省略すると、記録済みのメモを残します
- 記録した triage は、画面の右ペインにも、誰（人か AI エージェントか）がいつ記録したかと合わせて出ます（画面からは記録しません）

#### Skill

[skills/ghsa-triage/SKILL.md](skills/ghsa-triage/SKILL.md) に、triage の手順と判断基準をまとめています。使うプロジェクトの `.claude/skills/` か `~/.claude/skills/` にディレクトリごとコピーしてください。

```bash
mkdir -p ~/.claude/skills && cp -R skills/ghsa-triage ~/.claude/skills/
```

#### Skill に対応していないエージェント（AGENTS.md）

使うプロジェクトの `AGENTS.md` に、次のように書いておきます。

```markdown
## 依存ライブラリの脆弱性（ghsa-watch）

- `ghsa-watch agent summary` で未読数を確認し、`ghsa-watch agent list --unread --repo <このリポジトリ名>` で対象を絞り、`ghsa-watch agent show <ID>` で詳細を読む
- 影響を調べたら `ghsa-watch triage set <ID> --status <investigating|affected|not_affected|wont_fix> --note "<根拠>" --by agent` で記録する。not_affected は具体的な根拠があるときだけ
- `ghsa-watch sync` と `ghsa-watch read` は実行しない（取得と既読は人が行う）。人（by human）の triage は上書きしない
```

## 外部への通信

外部への HTTP 通信は `internal/httpc` に集め、接続先を許可リストで制限しています。

| 接続先 | 送る情報 |
|---|---|
| `api.github.com` | `github` 方式のリポジトリ名（ホスト元なので、普段の `gh` 操作と同じ）、公開されている依存先リポジトリの名前 |
| `osv-vulnerabilities.storage.googleapis.com` | エコシステム名だけ（`RubyGems`、`npm`） |
| `rubygems.org`、`registry.npmjs.org`、`api.deps.dev` | 公開レジストリにあるパッケージの名前だけ（自分が使っているバージョンは送らない） |

private リポジトリの名前、ロックファイルのパス、フォルダ名は、GitHub 以外には送りません。`serve` の画面と `agent` / `triage` は、外部と通信しません。`path` 方式の `fetch = true` では、普段の `git fetch` と同じくリモートに接続します。

パッケージ名を第三者に送るのは、公開レジストリ由来と判定したものだけです。

- `Gemfile.lock` の `GIT` / `PATH`、社内 gem サーバーの gem は送らない
- npm の `resolved` が `registry.npmjs.org` 以外のものは送らない
- pnpm と yarn berry は、ロックファイルと同じディレクトリからリポジトリのルートまでの `.npmrc` と `.yarnrc.yml` を読み、npmjs 以外のレジストリを指定したスコープのものは送らない
- 設定ファイルの `privacy.exclude_packages` に一致するものは送らない
- レジストリにない名前は deps.dev に送らない

`~/.npmrc` にだけ書いている private スコープは検出できません。その場合は `privacy.exclude_packages` に書いてください。

```toml
[privacy]
exclude_packages = ["@my-org/*", "my-company-*"]
```


# 関連ブログ

- [依存ライブラリの脆弱性情報を、GitHub Advisory Databaseに未掲載のGHSAも含めて、RSSリーダー風に読めるツールをGoで作ってみた - メモ的な思考的な](https://thinkami.hatenablog.com/entry/2026/12/06/230325)