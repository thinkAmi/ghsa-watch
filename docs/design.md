# ghsa-watch 設計ドキュメント

- ツール名 `ghsa-watch` は仮称
- 作成日: 2026-12-06
- 状態: MVP（第1〜第3段階）を実装済み。次の段階は §2.2

## 1. 背景と目的

### 1.1 背景

GHSA（GitHub Security Advisory）は、自分が直接使っているライブラリなら気づきやすい。一方、**依存ライブラリがさらに依存しているライブラリ（推移的依存）**のアドバイザリには気づきにくい。

既存ツール（Dependabot alerts、OSV-Scanner、Trivy など）は推移的依存までチェックできるが、どれも **GitHub Advisory Database（以下「グローバル DB」）に掲載されたアドバイザリ**だけが対象になる。メンテナーがリポジトリで公開しても、GitHub のレビューを経てグローバル DB に入るまでは、どのツールにも検出されない。

### 1.2 目的

1. 複数のリポジトリについて、**推移的依存を含むすべての依存ライブラリ**の脆弱性情報を集める
2. グローバル DB に入ったもの（OSV 経由）に加えて、**依存先リポジトリで公開済みだがグローバル DB 未掲載の GHSA** も集める
3. 集めた情報を **Feedly のような RSS リーダー風の画面**で読めるようにし、**リポジトリごとに既読・未読を管理**して、新着があるかを確認できるようにする
4. **LLM（AI エージェント）から読み取り、分析や修正を依頼できる**ようにする。ただし、使っていないときにトークンを消費しない方式にする
5. 個人の PC で動かす。データは **SQLite の 1 ファイル**に保存し、持ち運べるようにする

## 2. スコープ

### 2.1 MVP

| 項目 | 内容 |
|---|---|
| エコシステム | RubyGems、npm |
| ロックファイル | `Gemfile.lock`、`yarn.lock`（v1・v2）、`pnpm-lock.yaml`、`package-lock.json`（v1〜v3） |
| 監視対象の指定方法 | `github` 方式（API でロックファイルを取得）と `path` 方式（ローカルの clone を読む） |
| 脆弱性データ | OSV（RubyGems・npm）と、依存先リポジトリの GitHub security advisory |
| 照合 | バージョン範囲での照合 |
| 実行 | `ghsa-watch sync` を手動で実行 |
| API 制限 | 事前チェック、予備として残す回数の確保、制限中の停止と自動解除、続きからの再開 |
| 人向け | `ghsa-watch serve` でブラウザに 3 ペイン画面を表示 |
| AI 向け | CLI の `agent` サブコマンド（JSON / Markdown 出力）、`triage` サブコマンド、同梱の Skill |

### 2.2 次の段階

1. **依存経路の表示**（どの直接依存を経由して入ったか）。Gemfile.lock と pnpm から始め、package-lock.json、yarn.lock の順で対応する
2. Ruby の development / test グループの判定（Gemfile も読む）
3. HTTP の `/agent.md`（エージェント向けの要約エンドポイント）
4. 必要になった場合のみ MCP サーバー（CLI の薄いラッパー）
5. 他のエコシステム（PyPI など）

### 2.3 やらないこと

- 定期実行（launchd などへの登録）と、デスクトップ通知
- デスクトップアプリ（Wails など）
- LLM の自動実行
- 依存の自動更新、PR の自動作成
- デフォルトブランチ以外の監視（`github` 方式の場合）
- 到達可能性の解析（Ruby・npm は osv-scalibr でも非対応）

## 3. 用語

| 用語 | 意味 |
|---|---|
| グローバル DB | GitHub Advisory Database。`github/advisory-database` リポジトリで公開され、OSV にも取り込まれている |
| リポジトリ advisory | 各リポジトリのメンテナーが公開した security advisory（`GET /repos/{owner}/{repo}/security-advisories`） |
| `repo_only` | リポジトリ advisory として公開済みだが、グローバル DB（OSV）に GHSA ID が存在しないもの |
| 監視対象リポジトリ | 自分のリポジトリ。画面のフィードに相当する |
| 依存先リポジトリ | 依存パッケージのソースコードがあるリポジトリ |
| マニフェスト | 監視対象リポジトリ内のロックファイル 1 つ |
| エントリ | 「監視対象リポジトリ × 脆弱性 × パッケージ」の組。既読管理の単位で、画面の 1 行に相当する |

## 4. 全体構成

```text
                         ┌──────────────────────────────┐
  設定ファイル(TOML) ───▶│ core                         │
                         │  ├ inventory  依存の棚卸し    │──▶ GitHub API / ローカル git
                         │  ├ fetch      脆弱性データ取得 │──▶ OSV(GCS) / GitHub API / deps.dev ほか
                         │  ├ match      照合・エントリ更新│
                         │  ├ ratelimit  API制限の管理    │
                         │  └ query      読み取り用クエリ │
                         └──────────────┬───────────────┘
                                        │
                              ghsa-watch.sqlite（WAL）
                                        │
          ┌─────────────────────────────┼──────────────────────────┐
   ghsa-watch sync                ghsa-watch serve            ghsa-watch agent / triage
   （人が手動で実行）              （ブラウザ、人向け）          （CLI、AI 向け）
```

- 実行ファイルは 1 つ（`ghsa-watch`）。サブコマンドで役割を切り替える
- 画面と CLI は同じ query 層を使い、同じデータを見る

## 5. 監視対象と設定ファイル

### 5.1 設定ファイルの例

```toml
[github]
reserve = 500          # GitHub API の予備として残す回数
max_requests_per_sync = 2000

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

[privacy]
# 第三者サービスへの問い合わせから除外するパッケージ名のパターン
exclude_packages = ["my-company-*", "@my-org/*"]
```

- フォルダは 1 階層。1 つのリポジトリは 1 つのフォルダに属する
- 設定ファイルの内容は、`sync` のたびに DB に反映する

### 5.2 監視対象の 2 つの方式

| | `github` 方式 | `path` 方式 |
|---|---|---|
| clone | 不要 | 必要 |
| 取得方法 | GitHub API（リポジトリ情報 → tree → ロックファイルの blob） | `git ls-files` でロックファイルを探し、作業ツリーまたは `git show <ref>:<path>` で読む |
| private リポジトリの認証 | トークン（`gh auth token`） | 普段の git の認証（SSH 鍵など） |
| API の回数制限 | 消費する | 消費しない |
| 読む時点 | デフォルトブランチの最新 | 作業ツリー（コミット前も含む）、または `ref` で指定したブランチ |
| 変更の検知 | HEAD の SHA とロックファイルの blob SHA | ファイル内容のハッシュ、または ref の blob SHA |

- GitHub の SBOM API（`/dependency-graph/sbom`）は使わない。dependency graph が無効なリポジトリでは 404 になり（対象の 2 リポジトリとも 404 だった）、リポジトリの設定に依存してしまうため
- ロックファイルの探索では、`node_modules` と `vendor` を除外する

### 5.3 private リポジトリ

- `github` 方式: トークンに対象リポジトリの読み取り権限が必要
  - `gh auth login` で発行したトークンは、既定で `repo` スコープを含む
  - fine-grained PAT の場合は、Contents: Read と Metadata: Read
  - SAML SSO が有効な Organization の場合は、トークンの SSO 認可も必要
- `path` 方式: clone しておけば読める。`fetch = false` なら、どこにも通信しない
- 権限不足（404）の場合は、リポジトリ単位でエラーとして表示する

## 6. データソース

| データ | 取得元 | 用途 | 備考 |
|---|---|---|---|
| ロックファイル | GitHub API、またはローカル | 依存の一覧 | osv-scalibr の extractor で解析。中身はメモリ上で渡す |
| グローバル DB 相当 | OSV の `RubyGems/all.zip`、`npm/all.zip` | 照合、`repo_only` の判定 | ETag で変更時のみ取得。**自分の依存に出てくるパッケージの advisory だけ**を DB に取り込む（npm には `MAL-` の悪性パッケージ情報が大量にあるため） |
| 依存先リポジトリ | deps.dev、rubygems.org、npm registry | パッケージから GitHub リポジトリを特定 | パッケージ単位でキャッシュ（30 日で再確認）。先にレジストリ（npm は `/{name}/latest`、RubyGems は `/api/v1/gems/{name}.json`）のリンクを見て、GitHub のリンクがないときだけ deps.dev を使う |
| リポジトリ advisory | `GET /repos/{owner}/{repo}/security-advisories` | グローバル DB 未掲載の GHSA の検出 | ETag 付きで取得。304 は回数制限を消費しない |

## 7. sync の処理フロー

`ghsa-watch sync` を 1 回実行すると、次の処理が順番に実行される。

| # | 処理 | 内容 | 省略する条件 |
|---|---|---|---|
| 0 | 準備 | ロックファイルで多重起動を防止。設定を DB に反映。トークン取得。`GET /rate_limit` で残り回数を確認 | — |
| 1 | 依存の棚卸し | 監視対象ごとにロックファイルを探して解析し、マニフェストごとの依存一覧を最新の内容で置き換える。ロックファイルの追加・削除も反映する | HEAD やファイルのハッシュが前回と同じ |
| 2 | グローバル DB の更新 | OSV の all.zip を取得し、該当パッケージの advisory を取り込む | ETag / Last-Modified が前回と同じ |
| 3 | 依存先リポジトリの特定 | 新しく出てきた公開パッケージについて、ソースリポジトリを特定する | キャッシュが有効 |
| 4 | リポジトリ advisory の取得 | 依存先リポジトリごとに取得し、GHSA ID が OSV 側にあるかで `repo_only` を判定する | 304。上限に達したら残りは次回へ（取得が古いものから順に処理） |
| 5 | 照合 | 依存 × advisory を、バージョン範囲で照合する | 依存も advisory も変わっていない組み合わせ |
| 6 | エントリの更新 | 新着の作成、状態の更新、未読への戻し、解消の判定（§8） | — |
| 7 | 結果の表示 | 新着数、解消数、API の消費回数、未処理件数を表示する | — |
| 8 | 実行記録 | 所要時間、リクエスト数、残り回数、エラーを DB に記録する | — |

### 7.1 失敗時の扱い

- 処理ごとに独立させ、一部が失敗しても残りは続ける
- API 制限に達したら取得を打ち切り、取得済みのデータで 5〜8 を実行する
- ネットワークにつながらないときは、取得を省略して 5〜8 だけ実行する

### 7.2 補助のオプションとサブコマンド

```bash
ghsa-watch sync --repo thinkAmi-sandbox/oidc_op_rp-sample   # 特定のリポジトリだけ
ghsa-watch sync --dry-run                                   # エントリを更新せず、変化だけ表示
ghsa-watch sync --full                                      # キャッシュを無視して取り直す
ghsa-watch inventory                                        # 1 だけ
ghsa-watch fetch                                            # 2〜4 だけ
ghsa-watch match                                            # 5〜6 だけ（ネットワーク不要）
```

- `--repo` で絞るのは 1（棚卸し）と 5〜6（照合）だけ。2〜4 で取得する脆弱性データは、すべてのリポジトリで共通
- `fetch` と `match` は、取得済みのリポジトリ advisory から自分の依存に関係するものを選び直し、`repo_only` を判定し直す（通信しない）

## 8. 照合とエントリの状態

### 8.1 照合

- 照合の対象は「グローバル DB（OSV）の advisory」と「リポジトリ advisory」の両方
- バージョン比較には osv-scalibr の `semantic` を使う
- OSV 側の照合には osv-scalibr の `enricher/vulnmatch/osvlocal` を使う
- リポジトリ advisory の `vulnerable_version_range`（`>= 1.0, < 1.2.3` 形式）は、境界を自前で解析し、比較は `semantic` を使う
- 同じ脆弱性が複数のマニフェストにある場合は、1 つのエントリに複数の場所（`entry_locations`）を持たせる

### 8.2 エントリの種類

| 種類 | 意味 |
|---|---|
| `repo_only` | リポジトリ advisory として公開済みだが、グローバル DB 未掲載（最重要） |
| `global` | グローバル DB に掲載済み |

`repo_only` が後からグローバル DB に入った場合は、種類を `global` に変え、`entry_events` に `promoted` を記録する。

グローバル DB にあるかは、まず手元の OSV の all.zip（RubyGems、npm）のファイル名で判定する。all.zip に見つからなかったものだけ、GitHub の `GET /advisories/{ghsa_id}` で確かめる。グローバル DB では別のエコシステム（Maven など）にだけ載っている GHSA を、`repo_only` と誤判定しないため。

- レビュー済み（`type: reviewed`）なら掲載済みとし、以後は問い合わせない
- 404 と未レビュー（`unreviewed`。OSV に入らない）は未掲載とし、24 時間に 1 回だけ確かめ直す
- 送るのは公開済みの GHSA ID だけで、問い合わせ先は GitHub なので、§11 の方針に反しない

### 8.3 状態と既読の更新ルール

| 変化 | エントリの状態 | 既読状態 |
|---|---|---|
| 新たに該当した | 作成（`open`） | 未読 |
| グローバル DB に入った（`promoted`） | 種類を更新 | **未読に戻す** |
| 範囲変更などで、該当しない状態から該当する状態になった | `open` | **未読に戻す** |
| 深刻度が上がった | 更新 | **未読に戻す** |
| advisory が取り下げられた（withdrawn） | 更新 | **未読に戻す** |
| 修正済みのバージョンに上がり、該当しなくなった | `resolved` | そのまま |
| 依存から外れた | `resolved` | そのまま |
| バージョンや経路だけが変わり、まだ該当する | 表示内容を更新 | そのまま |

- 複数のマニフェストに該当する場合は、**すべての場所で解消したときに** `resolved` にする
- 変化はすべて `entry_events` に記録する（例: `resolved rack 3.0.9 → 3.1.9（rails_backend/Gemfile.lock）`）

### 8.4 triage（影響の判断）

人または AI が、エントリごとに判断を記録する。記録は CLI の `triage set` / `clear` で行う（画面では記録しない。§12.5）。

| triage の状態 | 意味 |
|---|---|
| なし | 未判断 |
| `investigating` | 調査中 |
| `affected` | 影響あり（要対応） |
| `not_affected` | 影響なし |
| `wont_fix` | 対応しない |

## 9. データモデル（SQLite）

- WAL モードで使う。書き込みは `sync` の 1 プロセスだけ（ロックファイルで保証）
- ドライバは `modernc.org/sqlite`（pure Go、cgo 不要）

```text
folders(id, name, sort_order)

repos(id, folder_id, name, source_type, github_owner, github_repo,
      local_path, ref, fetch, default_branch, head_sha, last_synced_at, last_error)
      -- source_type: github | path

manifests(id, repo_id, path, ecosystem, content_hash, parsed_at)

packages(id, ecosystem, name, registry, is_public,
         source_repo, source_repo_resolved_at)
      -- is_public: 公開レジストリ由来か（第三者への問い合わせ可否の判定に使う）

manifest_packages(manifest_id, package_id, version, is_direct)
      -- is_direct は Gemfile.lock の DEPENDENCIES など、判定できる形式のみ

advisories(vuln_id, source, in_global_db, severity, summary, details,
           published_at, modified_at, withdrawn_at, raw_json)
      -- source: osv | repo_advisory

advisory_packages(vuln_id, package_id, vulnerable_range, patched_versions)

entries(id, repo_id, vuln_id, package_id, kind, status,
        first_seen_at, updated_at, read_at, resolved_at)
        UNIQUE(repo_id, vuln_id, package_id)
      -- kind: repo_only | global
      -- status: open | resolved

entry_locations(entry_id, manifest_id, version, affected)

entry_events(id, entry_id, event, detail, at)
      -- event: created | promoted | reopened | severity_up | withdrawn | resolved | updated

triage(entry_id, status, note, updated_by, updated_at)
      -- updated_by: human | agent

http_cache(url, etag, last_modified, fetched_at)

rate_limits(host, remaining, limit_total, reset_at, blocked_until, updated_at)

fetch_queue(repo_full_name, last_fetched_at, priority)
      -- 依存先リポジトリの advisory 取得の順番と、途中で止まったときの続き

sync_runs(id, started_at, finished_at, result, requests, errors_json)
```

第1段階の実装では、次の列を追加した（`internal/store/migrations/0001_init.sql`）。

- `repos.source_key`: 設定ファイルのリポジトリと DB の行を結びつけるキー
- `packages.osv_synced_etag`: そのパッケージをどの all.zip で取り込んだか。zip が 304 でも、新しく出てきたパッケージの分だけ zip を読み直すために使う（そのため all.zip はキャッシュに残す）
- `manifest_packages.is_public`: マニフェストごとの公開レジストリ判定
- `advisories.aliases`、`entries.severity`、`entries.withdrawn_at`: 別名の表示、深刻度の上昇と取り下げの検知

第2段階では、次の列を追加した（`internal/store/migrations/0002_repo_advisories.sql`）。

- `packages.source_repo_note`: 依存先リポジトリを特定できなかった理由
- `advisories.repo_full_name`、`advisories.url`: リポジトリ advisory の取得元と、そのページの URL
- `rate_limits.backoff`、`rate_limits.reason`: 2 次制限が続いた回数と、制限中の理由
- `fetch_queue.pending`: 今回の巡回でまだ取得していないか。未処理のものが残っていれば次回はその続きから、残っていなければ全件で次の巡回を始める
- `fetch_queue.body`: 最後に 200 で取得した advisory の一覧（使う項目だけ）。304 のときはこれを使い、依存が増えたときも取り直さずに選び直せる
- `fetch_queue.last_status`、`fetch_queue.last_error`: 最後の取得結果（304 の割合を見込み回数の計算に使う）
- `fetch_queue.url`: 名前が変わったリポジトリのリダイレクト先。301 も回数制限を消費するので、次回からはここに直接問い合わせる

`internal/store/migrations/0003_global_checks.sql` で、`global_checks(vuln_id, in_global_db, type, checked_at)` を追加した。GitHub のグローバル DB に問い合わせた結果（§8.2）を持つ。
- `sync_runs.command`、`requests_json`、`not_modified`、`pending`、`limited`: 実行したコマンド、接続先ごとのリクエスト数、304 の数、未処理件数、取得を打ち切った理由

次の段階（依存経路）では、`manifest_packages` に経路を保存するテーブル（例: `dependency_edges(manifest_id, parent_package_id, child_package_id)`）を追加する。

## 10. API の回数制限への対応

### 10.1 方針

制限を超えそうな場合は API を呼ばずに止まり、リセット時刻を過ぎたら自動で制限を解除する。途中で止まっても、次回は続きから処理する。

### 10.2 仕組み

1. **実行前のチェック**: `GET /rate_limit`（回数を消費しない）で残り回数を確認し、`残り回数 - 予備の回数 < 見込み回数` なら、できる範囲だけ実行する
   - 予備の回数（既定 500）は、`gh` コマンドなど他のツールのために残す分。トークンの上限はユーザー単位で共有されるため
   - 見込み回数は、監視対象数、依存先リポジトリ数、前回の 304 の割合から見積もる
2. **実行中の監視**: レスポンスごとに `x-ratelimit-remaining` と `x-ratelimit-reset` を確認し、予備を下回りそうになったらキリのよいところで止める
3. **制限中の状態の保存**: 止まったら `rate_limits.blocked_until` にリセット時刻を記録する
   - その時刻までは、何度 `sync` を実行しても GitHub API を呼ばない（照合や表示など、API が不要な処理は動く）
   - 時刻を過ぎて最初の `sync` で、`/rate_limit` で回復を確認して自動的に解除する
4. **続きからの再開**: 未処理の依存先リポジトリは `fetch_queue` に残し、次回はそこから処理する
5. **2 次制限**: 403 / 429 を受けたら、`retry-after`（なければ 1 分から始めて、続くたびに延ばす）を `blocked_until` に記録する。リクエストは直列か少ない並列数で送る
6. **多重起動の防止**: ロックファイルで、同時に 1 つの `sync` しか実行できないようにする
7. **GitHub 以外の接続先**（deps.dev、rubygems.org、npm registry）も、接続先ごとに同じ仕組みで扱う

第2段階の実装では、次のようにした。

- 回数制限は `internal/ratelimit` にまとめ、`internal/httpc` がすべてのリクエストの前後で確かめる
- `max_requests_per_sync` は GitHub API だけに使う（設定が `[github]` の下にあるため）。数えるのは回数制限を消費したリクエストで、304 と `/rate_limit` は数えない
- 予備の回数（`reserve`）は、トークンがないときは使わない（トークンなしの上限は IP 単位で、`gh` などと共有しないため）
- 403 は、`retry-after` があるか、`x-ratelimit-remaining` が 0 か、本文に "rate limit" があるときだけ回数制限とみなす（権限不足の 403 と区別する）
- 依存先リポジトリの advisory は 4 並列（2 並列では 2 回目の sync に 600 件で 1 分 40 秒ほどかかったため）、依存先リポジトリの特定は npm 8 並列・RubyGems 3 並列で取得する。rubygems.org は 1 秒に 10 回までなので、120 ms の間隔を空ける
- 回数制限で止まった依存先リポジトリだけを未処理として残す。通信の失敗や 5xx はエラーとして記録し、次の巡回でやり直す

### 10.3 規模の見積もり

| 対象 | 依存数（概算） |
|---|---|
| railroads_test_app `rails_backend/Gemfile.lock` | gem 106 個 |
| oidc_op_rp-sample の Gemfile.lock（4 つ） | 例: 65 個、40 個 ほか |
| oidc_op_rp-sample の yarn.lock（2 つ） | 約 550 と約 660 エントリ |

- 初回の sync では、依存先リポジトリの advisory 取得が数百〜1,000 回程度になる見込み。PAT の上限（5,000 回/時）には収まる
- 2 回目以降は ETag によってほぼ 304 になり、回数をほとんど消費しない

### 10.4 状態の確認

```text
$ ghsa-watch status
GitHub API: 残り 480 / 5000（予備 500）  リセット 14:32（あと 23 分）  制限中
未処理の依存先リポジトリ: 312 件
最終 sync: 2026-12-06 14:09（一部取得を省略）
```

## 11. プライバシー（外部への送信）

### 11.1 方針

private リポジトリの名前、ロックファイルのパス、設定ファイルのフォルダ名やプロジェクト名は、**GitHub 以外には送らない**。

| 問い合わせ先 | 送る情報 | private リポジトリの名前 |
|---|---|---|
| GitHub（`github` 方式でのロックファイル取得） | `repos/{owner}/{repo}/...` | 含まれる（ホスト元なので、普段の `gh` 操作と同じ） |
| GitHub（`path` 方式の `git fetch`） | リモートの URL | 含まれる（普段の `git fetch` と同じ） |
| GitHub（依存先リポジトリの advisory 取得） | 公開されている依存先リポジトリの名前 | 含まれない |
| OSV のデータ（GCS） | エコシステム名だけ | 含まれない |
| deps.dev、rubygems.org、npm registry | 公開レジストリにあるパッケージの名前（自分が使っているバージョンは送らない。deps.dev には deps.dev が既定とするバージョンを送る） | 含まれない |

### 11.2 担保の方法

1. 外部への HTTP 通信は 1 つのクライアントに集め、接続先を許可リストで制限する
2. 第三者向けの問い合わせ関数は、「公開レジストリのパッケージ名」を表す専用の型しか受け取らない
   - 型は `internal/pubpkg` の `Name`。作るのは `store.PublicPackages` だけで、ほかの場所で作っていないことをテストで確かめる
3. 公開レジストリ由来のパッケージだけを問い合わせる
   - Gemfile.lock の `GEM remote: https://rubygems.org/` 以外（`GIT` / `PATH`、社内 gem サーバー）は対象外
   - npm の `resolved` が `registry.npmjs.org` 以外（GitHub Packages、`git+ssh://` など）は対象外
   - pnpm と yarn berry（ロックファイルにレジストリの URL がない）は、ロックファイルと同じディレクトリからリポジトリのルートまでの `.npmrc` と `.yarnrc.yml` を読み、npmjs 以外のレジストリを指定したスコープは対象外。既定のレジストリが npmjs 以外なら、そのロックファイルのすべてが対象外。`.yarnrc.yml` の `npmScopes` に書かれたスコープは、npmjs を明示していない限り対象外（認証付きの private パッケージのことがあるため）
   - 1 つでも公開レジストリ以外から取得しているマニフェストがあるパッケージは対象外
   - レジストリにない名前（private パッケージの名前かもしれない）は、deps.dev には送らない
   - 設定ファイルの `privacy.exclude_packages` に一致するものは対象外
4. テストで、GitHub 以外への全リクエスト（URL、ヘッダー、ボディ）に、設定したリポジトリ名が含まれないことを確認する
5. `User-Agent` は汎用の値（`ghsa-watch/<version>`）にし、利用統計は送らない
6. osv-scalibr の `vulnmatch/osvdev`（osv.dev API で照合する機能）は使わない

## 12. 人向け画面（ブラウザ）

### 12.1 起動

```bash
ghsa-watch serve --open
```

- `127.0.0.1` だけで待ち受ける
- Go の `net/http` + `html/template` + htmx。テンプレートと静的ファイルは `embed` で埋め込み、単一バイナリのまま配布する
- ダークモードはブラウザの設定（`prefers-color-scheme`）に合わせる

### 12.2 画面構成（Feedly 風の 3 ペイン）

```text
┌──────────────────┬──────────────────────────────────────────┬─────────────────────┐
│ すべて        12 │ ● oidc_op_rp…  rack 3.0.9  [DB未掲載][high]│ GHSA-xxxx           │
│ ▾ Rails       12 │   railroads…   nokogiri 1.16.5 [moderate]   │ rack < 3.1.9        │
│   railroads…   9 │   oidc_op_rp…  nanoid 3.3.6   [影響なし]    │ 修正: 3.1.9         │
│   oidc_op_rp…  3 │ ○ railroads…   rack 3.0.9     [解消 3.1.9]  │ 場所: rails_backend │
│                  │                                            │  /Gemfile.lock      │
│ [同期] 残り 4520 │ [未対応のみ ▾] [すべて既読]                   │ [未読に戻す]        │
└──────────────────┴──────────────────────────────────────────┴─────────────────────┘
```

- **左**: フォルダとリポジトリのツリーと未読数。未読のうち DB 未掲載（`repo_only`）がある場合は、その件数も黄色で並べる。同期ボタンと API の残り回数
- **中央**: エントリの一覧
  - 「DB 未掲載のみ」の切り替えで、`repo_only` のエントリだけに絞れる（2026-12-06 追加。DB 未掲載のものを拾うことがこのツールの主な目的のため）。「未対応のみ / すべて」やフォルダ・リポジトリの選択と組み合わせられる
  - フォルダを選ぶと、配下の全リポジトリのエントリを新しい順に混ぜて表示する（リポジトリ名の列付き）
  - リポジトリを選ぶと、そのリポジトリのエントリだけを表示する
- **右**: 詳細（advisory の本文、影響範囲、修正済みバージョン、場所、イベント履歴）。triage は、記録があるときだけ読み取り専用で表示する

### 12.3 既読管理

- 既読はエントリ単位（＝リポジトリ単位）。同じ GHSA が 2 つのリポジトリに該当する場合は別々のエントリで、既読も別々に管理する
- 詳細を開いたら既読にする
- 「すべて既読」は、フォルダで実行すると配下すべて、リポジトリで実行するとそのリポジトリだけを既読にする

### 12.4 表示のルール

| 軸 | 状態 | 表示 |
|---|---|---|
| 既読 / 未読 | 未読 | 太字のタイトルと、左端の青い点 |
|  | 既読 | 通常の太さで、少し薄い文字色 |
| 対応状況 | 未対応 | 通常の色と、深刻度のバッジ（critical / high は赤系） |
|  | 解消済み | 灰色の取り消し線と、緑の「解消 <バージョン>」バッジ。未読なら点を灰色にする |
|  | triage 済み（`not_affected` / `wont_fix`） | 灰色の文字と、「影響なし」などのバッジ |
| 種類 | `repo_only` | 黄色系の「DB 未掲載」バッジ |

- 色だけに頼らず、太さ、点、取り消し線、バッジでも判別できるようにする
- 既定では未対応のものだけを表示し、切り替えで解消済みと triage 済みも表示する
- 未読数は「未対応かつ未読」のものだけを数える

### 12.5 実装（第3段階）

- コードは `internal/web`。ポートの既定は 8765（ブックマークできるよう固定。`--port 0` なら空いているポート）
- 画面の状態（フォルダ・リポジトリ、未対応のみかすべてか、DB 未掲載だけか、開いているエントリ）は URL のクエリ（`folder`、`repo`、`all=1`、`kind=repo_only`、`entry`）で持つ。ツリーでフォルダやリポジトリを移っても、表示の条件（`all`、`kind`）は保つ。再読み込みやブックマークで同じ表示に戻る
- htmx は npm の `htmx.org` 2.0.11 の `htmx.min.js` をリポジトリに同梱し、`embed` で埋め込む。入手元と SHA-256 は `internal/web/static/README.md` に記録した。実行時に CDN から読み込むと、画面を開くたびに外部と通信するため
- 詳細を開く要求（`GET /ui/entries/{id}`）で既読にし、一覧の行とツリーの未読数を out-of-band で更新する。「未読に戻す」ボタンも置いた
- 「すべて既読」は、表示中の範囲を既読にする。「未対応のみ」の表示中なら未対応の未読だけ、「すべて」の表示中なら解消済みと triage 済みも含める。「DB 未掲載のみ」の表示中なら `repo_only` だけ
- 画面では triage を記録しない（2026-12-06 決定。当面このアプリでは triage を行わないため）。CLI（`triage set` / `clear`）で記録したものがあるときだけ、状態・メモ・記録者（人か AI エージェントか）・日時を右ペインに読み取り専用で表示する。記録用のフォームと `POST /ui/entries/{id}/triage` は置かない。CLI、Skill、DB の `triage` テーブルは残しており、使うことにしたら画面にフォームを戻せばよい
- 同期ボタンは、serve のプロセスの中で sync（`sync` と同じ処理）を実行する。設定ファイルは実行のたびに読み直す。CLI の sync と同じロックファイルを使い、どちらかが実行中ならもう一方は始めない。画面は sync の状態を定期的に（実行中は 2 秒、それ以外は 15 秒ごとに）確かめ、CLI での sync も含めて新しい sync が終わっていれば、ツリーと一覧を読み直す
- ローカルのサーバーでも、ほかのサイトから読み書きされないようにする
  - `Host` ヘッダーが `127.0.0.1:<port>` か `localhost:<port>` 以外なら拒否する（DNS リバインディング対策）
  - 状態を変える要求（既読・未読、すべて既読、同期）は、htmx が付ける `HX-Request` ヘッダーがあり、`Origin` と `Sec-Fetch-Site` が同じオリジンのものだけ受け付ける（CSRF 対策。カスタムヘッダーは他のサイトから送れない）
  - `Referrer-Policy: no-referrer` で、advisory などの外部リンクに画面の URL（リポジトリ名を含む）を送らない
  - `Content-Security-Policy` で、同梱したスクリプトとスタイル以外を読み込まない。htmx の設定で `allowEval: false`、`allowScriptTags: false`、`selfRequestsOnly: true` にし、`hx-on` は使わない

## 13. AI（LLM）連携

### 13.1 方針

- MCP サーバーは使わない。登録しているだけで、ツール名と説明文の分のトークンを毎回のセッションで消費するため
- **CLI を AI エージェント向けの窓口**にし、**Skill** で使い方を教える。Skill は、起動時には名前と説明文だけが読み込まれ、呼び出したときに本文が読み込まれる
- 定期的な LLM の自動実行はしない

### 13.2 CLI（エージェント向け）

```bash
ghsa-watch agent summary                       # 未読数をフォルダ・リポジトリ・種類別に数行で返す
ghsa-watch agent list --unread --repo oidc_op_rp-sample --kind repo_only --format md
ghsa-watch agent show <entry-id> --format md   # 本文、影響範囲、修正済みバージョン、場所
ghsa-watch triage set <entry-id> --status not_affected --note "該当機能を使っていない"
ghsa-watch read <entry-id>
```

- 一覧は 1 件 1 行の要約にとどめ、詳細は `show` で個別に取得する（トークン消費を段階的にする）
  - `agent list` は既定で 50 件まで（`--limit` で変える）。`--untriaged` で triage のないもの（未判断）だけに絞れる
  - `agent summary` は、未対応かつ未読・未対応・未判断の件数と、最終 sync の日時を返す
- advisory の生 JSON は `--raw` を付けたときだけ出力する
- `--format json` と `--format md` の両方に対応する
- `triage set` の結果は、画面からも確認できる
- `triage set` の `--by` は `human`（既定）か `agent`。Skill からは `--by agent` で記録する。`--note` を省略すると記録済みのメモを残す。`triage clear <entry-id>` で「なし（未判断）」に戻す
- 状態や種類は、エージェントがそのまま CLI に渡せるよう、コード（`repo_only`、`not_affected` など）で出力する。出力の整形は `internal/agentout`、データは画面と同じ `internal/store` のクエリから取る

### 13.3 Skill

- リポジトリに `skills/ghsa-triage/SKILL.md` を同梱し、使うプロジェクトの `.claude/skills/` か `~/.claude/skills/` に配置する
- 本文には次の手順と判断基準を書く
  1. `agent summary` で全体を把握する
  2. `agent list` で対象を絞る
  3. `agent show` で詳細を確認する
  4. 該当するコードを調べる
  5. `triage set` で判断を記録する
- Skill に対応していないエージェントでは、`AGENTS.md` に CLI の使い方を数行書いて代用する（例は README）
- 判断基準として、次も Skill に書いた
  - `not_affected` は具体的な根拠があるときだけ。調べきれなければ `investigating`
  - `wont_fix`（対応しない）は人が決める。エージェントは提案にとどめる
  - 人（`by human`）の triage は上書きしない。既読（`read`）と `sync` はエージェントからは実行しない

## 14. CLI コマンド一覧

| コマンド | 説明 |
|---|---|
| `ghsa-watch sync` | 依存の棚卸しから照合、エントリの更新までを実行する |
| `ghsa-watch inventory` / `fetch` / `match` | sync の一部だけを実行する |
| `ghsa-watch status` | API 制限の状態、未処理件数、最終 sync を表示する |
| `ghsa-watch serve` | ブラウザ用の画面を起動する |
| `ghsa-watch list` / `show` / `read` | 人向けの CLI での閲覧と既読操作 |
| `ghsa-watch agent summary` / `list` / `show` | AI 向けの出力 |
| `ghsa-watch triage set` / `clear` | triage の記録と取り消し |

## 15. 技術スタック

| 項目 | 採用 | 理由 |
|---|---|---|
| 言語 | Go 1.27 | osv-scalibr をライブラリとして使える。単一バイナリで可搬性が高い |
| バージョン管理 | mise（`mise.toml`）、`GOTOOLCHAIN=local` | Go のツールチェーン自動切り替えとの二重管理を避ける |
| ロックファイル解析 | osv-scalibr の extractor（`ruby/gemfilelock`、`javascript/yarnlock`、`javascript/pnpmlock`、`javascript/packagelockjson`） | 各形式とバージョンに対応済み。`input.Reader` から読むのでメモリ上で渡せる |
| バージョン比較 | osv-scalibr の `semantic` | RubyGems、npm を含む各エコシステムの比較ルール |
| OSV との照合 | osv-scalibr の `enricher/vulnmatch/osvlocal` | ダウンロードした OSV データで手元照合 |
| DB | SQLite（`modernc.org/sqlite`、WAL） | データ量が小さく、1 ファイルで持ち運べる |
| 画面 | `net/http` + `html/template` + htmx + `embed` | JavaScript のビルド環境が不要 |
| 設定ファイル | TOML | — |

osv-scalibr は API の変更が比較的頻繁なので、`go.mod` でバージョンを固定し、更新はまとめて行う。

### 15.1 開発環境（Go のインストールと利用）

Go は mise でプロジェクト単位にインストールする。

#### インストール

```bash
mise use go@1.27
```

`mise.toml`:

```toml
[tools]
go = "1.27"

[env]
GOTOOLCHAIN = "local"
```

- `go = "1.27"` は 1.27 系の最新パッチを使う指定。パッチまで固定したい場合は `"1.27.4"` のように書く
- `GOTOOLCHAIN = "local"` で、`go.mod` の記述によって Go が別バージョンのツールチェーンを自動でダウンロードするのを防ぐ。mise で指定したバージョンだけを使う
- シェル連携（`mise activate`）があれば、このディレクトリに `cd` するだけで指定バージョンの `go` が使われる
- 別の PC では、clone して `mise install` を実行すれば同じバージョンがそろう

#### モジュールの初期化と依存の追加

```bash
go mod init github.com/<owner>/ghsa-watch
```

```bash
go get github.com/google/osv-scalibr@<固定するバージョン> modernc.org/sqlite
```

- `go.mod` の `go` 行は、mise で指定したバージョン以下にする。`GOTOOLCHAIN=local` のときにこれより新しいと、ビルドがエラーになる
- osv-scalibr は `@latest` ではなく、特定のバージョンを指定して固定する

#### ビルドとテスト

```bash
go build -o bin/ghsa-watch ./cmd/ghsa-watch
```

```bash
go test ./...
```

よく使うコマンドは、`mise.toml` の `[tasks]` に登録して `mise run build` のように実行できるようにする。

#### 開発用ツール（任意）

`gopls` などの Go 製ツールも、mise の `go` バックエンドで管理できる。

```bash
mise use go:golang.org/x/tools/gopls@latest
```

#### 配布

配布物はビルド済みの単一バイナリとする。ツールを使うだけなら、Go も mise も不要。

## 16. ディレクトリ構成（案）

```text
.
├── cmd/ghsa-watch/        # main とサブコマンド
├── internal/
│   ├── config/            # 設定ファイルの読み込み
│   ├── source/            # github 方式・path 方式のロックファイル取得
│   ├── inventory/         # osv-scalibr での解析
│   ├── advisory/          # OSV 取り込み、リポジトリ advisory 取得
│   ├── resolve/           # パッケージ → 依存先リポジトリ
│   ├── pubpkg/            # 「公開レジストリのパッケージ名」の型
│   ├── match/             # 照合とエントリ更新
│   ├── httpc/             # 外部通信の一元化（許可リスト、ETag、回数制限）
│   ├── ratelimit/
│   ├── store/             # SQLite（スキーマ、マイグレーション、クエリ）
│   ├── web/               # serve（テンプレート、静的ファイル）
│   └── agentout/          # agent サブコマンドの出力整形
├── skills/ghsa-triage/SKILL.md
├── docs/design.md
├── mise.toml
└── go.mod
```

## 17. 決定事項の記録

| 決定 | 理由 | 検討した他の案 |
|---|---|---|
| Go で実装する | osv-scalibr（ロックファイル解析、バージョン比較、OSV 照合）をライブラリとして使え、自前実装が大きく減る | Rust（環境はあるが、osv-scalibr は CLI 経由でしか使えず、バージョン比較などを自前で書く必要がある） |
| ロックファイルを直接取得する | リポジトリ設定（dependency graph）に依存しない | GitHub SBOM API（対象リポジトリで 404 だった） |
| グローバル DB として OSV の all.zip を使う | 照合と `repo_only` 判定の両方に使え、API を消費しない。例外として、all.zip に見つからない GHSA だけは `GET /advisories/{ghsa_id}` で確かめる（§8.2） | `github/advisory-database` の clone、GraphQL の `securityAdvisories` |
| 定期実行しない | 手動の `sync` で十分。API 制限の仕組みで実行し過ぎを防ぐ | launchd による定期実行と通知 |
| 人向けはブラウザ画面だけ | デスクトップアプリへのこだわりはなく、ブラウザで十分 | Wails によるデスクトップアプリ、PWA |
| AI 向けは CLI と Skill | 使っていないときのトークン消費がほぼゼロ | MCP サーバー（ツール名と説明文の分を毎回消費）、HTTP エンドポイント |
| 既読はリポジトリ単位 | 同じ GHSA でも、リポジトリごとに対応状況が違う | GHSA 単位の既読 |
| 依存経路はツール側で持つ（次の段階） | 監視対象の時点の状態で一貫して計算でき、画面表示や絞り込みにも使える | AI が修正時にその場で調べる |

## 18. 未決事項とリスク

### 18.1 未決事項

- 依存経路の解析を始めるまでの間、次の 2 点を MVP に含めるか
  - `agent show` に経路確認用のコマンド（`yarn why` など）を添える
    - 第3段階では、Skill の手順に経路を調べるコマンド（`npm explain`、`yarn why`、`pnpm why`、Gemfile.lock の `specs:`）を書いた。`agent show` の出力には添えていない
  - Gemfile.lock の `DEPENDENCIES` から直接依存かどうかを判定する
- （決定済み）pnpm と yarn berry の公開判定: `.npmrc` と `.yarnrc.yml` も読む（§11.2 の 3）。設定ファイルがあるときだけ、`github` 方式では取得の API を余計に使う。`~/.npmrc` にしかないスコープは検出できないので、`privacy.exclude_packages` で補う（2026-12-06）
- （決定済み）`repo_only` の判定: GHSA ID が、手元にある OSV の all.zip のファイル名（`<ID>.json`）にあるかで判定する。自分の依存の advisory だけを取り込んだ DB では、別のパッケージ名で掲載されたものを判定できないため。all.zip は RubyGems と npm しか持たないので、見つからなかったものだけ GitHub のグローバル DB に問い合わせる（§8.2。2026-12-06）
- （決定済み）htmx の入手方法: npm の `htmx.org` の `htmx.min.js` をリポジトリに同梱し、`embed` で埋め込む。実行時に CDN から読み込むと §11 の方針（外部への送信）に反するため。入手元と SHA-256 は `internal/web/static/README.md` に記録する（2026-12-06）
- （決定済み）ツールの名称とモジュールパス: `ghsa-watch`、`github.com/thinkAmi/ghsa-watch`（2026-12-06）
- （決定済み）既定の置き場所: 設定 `~/.config/ghsa-watch/config.toml`、DB `~/.local/share/ghsa-watch/ghsa-watch.sqlite`、OSV の all.zip `~/.cache/ghsa-watch/osv/`。macOS でも XDG 風のパスを使い、フラグ・環境変数（`GHSA_WATCH_CONFIG`、`GHSA_WATCH_DB`、`GHSA_WATCH_HOME`）で上書きできる。リポジトリ内に置かないのは、private リポジトリ名を含む設定が公開リポジトリに入るのを防ぐためと、AI エージェントが別のディレクトリから実行するため。忘れたときは `ghsa-watch paths` で確認する（2026-12-06）

### 18.2 リスク

| リスク | 対策 |
|---|---|
| パッケージから依存先リポジトリを特定できない（`source_code_uri` 未設定、GitHub 以外でホスト） | deps.dev とレジストリを併用。特定できなかったものは「未調査」として一覧に出す |
| リポジトリ advisory に、別のエコシステムや別パッケージのものが含まれる | advisory の `vulnerabilities[].package` で絞り込む |
| osv-scalibr の API 変更 | バージョンを固定し、まとめて追従する |
| GitHub の「リポジトリ advisory がグローバル DB に入るまで」の期間は公表されていない | `repo_only` から `global` への変化を記録し、実データで確認する |
| OSV データの反映には GitHub 側から多少の遅れがある | 一時的に `repo_only` と誤判定されうる。`promoted` イベントで追跡する |
