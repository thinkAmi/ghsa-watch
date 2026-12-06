-- 第2段階: 依存先リポジトリの特定、リポジトリ advisory の取得、API の回数制限（docs/design.md §6、§7、§10）。
-- 設計からの追加:
--   packages.source_repo_note   依存先リポジトリを特定できなかった理由（特定できたら NULL）
--   advisories.repo_full_name   source = repo_advisory のときの取得元リポジトリ（owner/repo）
--   advisories.url              画面や CLI に出す URL（リポジトリ advisory はグローバル DB の URL がないため）
--   rate_limits.backoff         2 次制限が続いた回数（待ち時間を延ばすため）
--   rate_limits.reason          制限中の理由
--   fetch_queue.pending         今回の巡回でまだ取得していない（1）か
--   fetch_queue.body            最後に 200 で取得した advisory の一覧（必要な項目だけの JSON）。304 のときに使う
--   fetch_queue.last_status / last_error  最後の取得結果
--   fetch_queue.url             リダイレクト先（名前が変わったリポジトリ）。次回はここに直接問い合わせ、301 で回数を消費しない
--   sync_runs.command 以降      実行したコマンド、接続先ごとのリクエスト数、304 の数、未処理件数、取得を打ち切った理由

ALTER TABLE packages ADD COLUMN source_repo_note TEXT;

ALTER TABLE advisories ADD COLUMN repo_full_name TEXT;
ALTER TABLE advisories ADD COLUMN url TEXT;

ALTER TABLE rate_limits ADD COLUMN backoff INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rate_limits ADD COLUMN reason TEXT;

ALTER TABLE fetch_queue ADD COLUMN pending INTEGER NOT NULL DEFAULT 1;
ALTER TABLE fetch_queue ADD COLUMN body TEXT;
ALTER TABLE fetch_queue ADD COLUMN last_status INTEGER;
ALTER TABLE fetch_queue ADD COLUMN last_error TEXT;
ALTER TABLE fetch_queue ADD COLUMN url TEXT;

ALTER TABLE sync_runs ADD COLUMN command TEXT;
ALTER TABLE sync_runs ADD COLUMN requests_json TEXT;
ALTER TABLE sync_runs ADD COLUMN not_modified INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sync_runs ADD COLUMN pending INTEGER;
ALTER TABLE sync_runs ADD COLUMN limited TEXT;

CREATE INDEX packages_source_repo ON packages(source_repo);
