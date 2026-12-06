---
name: ghsa-triage
description: ghsa-watch が集めた依存ライブラリの脆弱性（GHSA / OSV）を読み、自分のコードへの影響を調べて triage を記録する。「脆弱性を確認して」「ghsa-watch の未読を見て」「この GHSA は影響ある？」「依存の advisory をトリアージして」といった依頼で使う。
---

# ghsa-watch の triage

ghsa-watch は、監視対象リポジトリのロックファイルから推移的依存を含む全依存を取り出し、脆弱性情報と照合して、「リポジトリ × 脆弱性 × パッケージ」のエントリとして管理している。この Skill では、CLI で状況を把握し、該当するコードを調べて、影響の判断（triage）を記録する。

- 取得（`ghsa-watch sync`）は人が実行する。データが古そうでも、自分からは sync しない（GitHub API の回数を使うため）。最終 sync の日時は `agent summary` に出る
- 出力は `--format md`（既定）か `--format json`。advisory の生 JSON は `agent show --raw` のときだけ出るので、必要なときだけ付ける
- 判断の記録には必ず `--by agent` を付ける。人の記録と区別するため

## 手順

### 1. 全体を把握する

```bash
ghsa-watch agent summary
```

未読数がフォルダ・リポジトリ・種類別に出る。`repo_only`（リポジトリ advisory として公開済みだが、グローバル DB に未掲載）は Dependabot などでは検出されないので、最優先で見る。

### 2. 対象を絞る

```bash
ghsa-watch agent list --unread --kind repo_only
ghsa-watch agent list --untriaged --repo <リポジトリ名>
```

- 1 件 1 行で、`#ID リポジトリ | パッケージ バージョン | advisory | 深刻度 | 状態 | 修正済み | 概要` が出る
- 既定は未対応（解消済みと、triage で not_affected / wont_fix にしたものを除く）の 50 件まで。`--all` で全件、`--limit` で件数を変えられる
- 作業中のリポジトリのエントリだけを見るときは `--repo` で絞る。リポジトリ名は `agent summary` に出ているものを使う

### 3. 詳細を確認する

```bash
ghsa-watch agent show <ID>
```

影響範囲（`vulnerable_range`）、修正済みバージョン（`patched`）、場所（どのロックファイルの、どのバージョンか）、advisory の本文、イベント、記録済みの triage が出る。

### 4. 該当するコードを調べる

作業ディレクトリが、エントリのリポジトリの clone であることを確かめてから調べる。

1. **該当するバージョンか**: `locations` のロックファイルを開き、`vulnerable_range` に入っているかを確かめる（`affected` と出ていれば該当）
2. **どの依存から入っているか**: 直接依存か、どの直接依存を経由した推移的依存かを調べる
   - npm: `npm explain <pkg>`、`yarn why <pkg>`、`pnpm why <pkg>`
   - Ruby: `Gemfile` に書いてあるか。なければ `Gemfile.lock` の `specs:` で、どの gem の依存に名前が出ているかを探す
3. **使い方が該当するか**: advisory の本文から、脆弱な関数・オプション・入力の条件を読み取り、コード（とその依存の使い方）で、その経路を通るかを探す
4. **実行時に使われるか**: 開発・テスト専用の依存（`devDependencies`、Gemfile の `:development` / `:test` グループ）か。ビルド時だけ使うものか
5. **修正方法**: 修正済みバージョンがあるか、直接依存の更新で入るか

### 5. 判断を記録する

```bash
ghsa-watch triage set <ID> --status <状態> --note "<根拠>" --by agent
```

| 状態 | 使うとき |
|---|---|
| `affected` | 脆弱な経路を通る、または通らないと言い切れない。要対応 |
| `not_affected` | 通らないという**具体的な根拠**がある（該当する関数を使っていない、該当するバージョンではない、など） |
| `investigating` | 調べきれなかった。何が残っているかを `--note` に書く |
| `wont_fix` | 使わない。「対応しない」は人が決めることなので、エージェントは提案にとどめ、`--note` で理由を添えて人に伝える |

`--note` には、人があとで確かめられるように、根拠を短く書く。

- 調べた場所（ファイル、関数）と、経路（例: `rails → actionpack → rack`）
- 判断の理由（例: 「`Rack::Multipart` を使う経路がない。アップロード機能なし」）
- 対応方法（例: 「rack を 3.1.9 以上に上げる。`bundle update rack`」）

記録は画面（`ghsa-watch serve`）の右ペインにも「AI エージェントが記録」と出る。

## 守ること

- **人の判断を上書きしない**: `agent show` の triage が `by human` のときは、状態を変えない。違う判断になったら、変えずにユーザーに伝える
- **既読にしない**: 未読は人が新着に気づくためのもの。ユーザーに頼まれない限り `ghsa-watch read` は実行しない
- **not_affected は慎重に**: 根拠を示せないときは `affected` か `investigating` にする
- **private な情報を外に出さない**: リポジトリ名、ファイルパス、コードを、advisory の調査のために外部のサービスに送らない
- **直さない**: 依存の更新やコードの修正は、ユーザーに頼まれたときだけ行う
- triage を消すときは `ghsa-watch triage clear <ID>`（自分が記録したものだけ）

## 報告

最後に、ユーザーへ次の形で短く報告する。

- 調べたエントリの数と、状態ごとの件数
- `affected` のものは、エントリの ID、パッケージ、理由、対応方法
- 人の判断が必要なもの（`wont_fix` の提案、人の triage と食い違ったもの、調べきれなかったもの）
