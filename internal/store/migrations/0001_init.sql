-- 第1段階のスキーマ。docs/design.md §9 に沿う。
-- 設計からの追加:
--   repos.source_key    設定ファイルのリポジトリと DB の行を結びつけるキー
--   packages.osv_synced_etag  そのパッケージをどの all.zip（ETag）で取り込んだか
--   entries.severity    深刻度が上がったかを判定するために、前回の深刻度を持つ
--   entries.withdrawn_at  取り下げを一度だけ通知するため

CREATE TABLE folders (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE,
  sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE repos (
  id             INTEGER PRIMARY KEY,
  folder_id      INTEGER NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
  source_key     TEXT NOT NULL UNIQUE,
  name           TEXT NOT NULL UNIQUE,
  source_type    TEXT NOT NULL CHECK (source_type IN ('github', 'path')),
  github_owner   TEXT,
  github_repo    TEXT,
  local_path     TEXT,
  ref            TEXT,
  fetch          INTEGER NOT NULL DEFAULT 0,
  sort_order     INTEGER NOT NULL DEFAULT 0,
  default_branch TEXT,
  head_sha       TEXT,
  last_synced_at TEXT,
  last_error     TEXT
);

CREATE TABLE manifests (
  id           INTEGER PRIMARY KEY,
  repo_id      INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  path         TEXT NOT NULL,
  ecosystem    TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  parsed_at    TEXT NOT NULL,
  UNIQUE (repo_id, path)
);

CREATE TABLE packages (
  id                      INTEGER PRIMARY KEY,
  ecosystem               TEXT NOT NULL,
  name                    TEXT NOT NULL,
  registry                TEXT,
  is_public               INTEGER NOT NULL DEFAULT 0,
  source_repo             TEXT,
  source_repo_resolved_at TEXT,
  osv_synced_etag         TEXT,
  UNIQUE (ecosystem, name)
);

CREATE TABLE manifest_packages (
  manifest_id INTEGER NOT NULL REFERENCES manifests(id) ON DELETE CASCADE,
  package_id  INTEGER NOT NULL REFERENCES packages(id),
  version     TEXT NOT NULL,
  is_direct   INTEGER,           -- NULL は判定できない形式
  is_public   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (manifest_id, package_id, version)
);
CREATE INDEX manifest_packages_package ON manifest_packages(package_id);

CREATE TABLE advisories (
  vuln_id      TEXT PRIMARY KEY,
  source       TEXT NOT NULL CHECK (source IN ('osv', 'repo_advisory')),
  in_global_db INTEGER NOT NULL DEFAULT 0,
  severity     TEXT,
  summary      TEXT,
  details      TEXT,
  aliases      TEXT,             -- カンマ区切り
  published_at TEXT,
  modified_at  TEXT,
  withdrawn_at TEXT,
  raw_json     TEXT NOT NULL
);

CREATE TABLE advisory_packages (
  vuln_id          TEXT NOT NULL REFERENCES advisories(vuln_id) ON DELETE CASCADE,
  package_id       INTEGER NOT NULL REFERENCES packages(id),
  vulnerable_range TEXT,
  patched_versions TEXT,
  PRIMARY KEY (vuln_id, package_id)
);
CREATE INDEX advisory_packages_package ON advisory_packages(package_id);

CREATE TABLE entries (
  id            INTEGER PRIMARY KEY,
  repo_id       INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  vuln_id       TEXT NOT NULL REFERENCES advisories(vuln_id),
  package_id    INTEGER NOT NULL REFERENCES packages(id),
  kind          TEXT NOT NULL CHECK (kind IN ('repo_only', 'global')),
  status        TEXT NOT NULL CHECK (status IN ('open', 'resolved')),
  severity      TEXT,
  withdrawn_at  TEXT,
  first_seen_at TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  read_at       TEXT,
  resolved_at   TEXT,
  UNIQUE (repo_id, vuln_id, package_id)
);

CREATE TABLE entry_locations (
  entry_id    INTEGER NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
  manifest_id INTEGER NOT NULL REFERENCES manifests(id) ON DELETE CASCADE,
  version     TEXT NOT NULL,
  affected    INTEGER NOT NULL,
  PRIMARY KEY (entry_id, manifest_id, version)
);

CREATE TABLE entry_events (
  id       INTEGER PRIMARY KEY,
  entry_id INTEGER NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
  event    TEXT NOT NULL CHECK (event IN ('created', 'promoted', 'reopened', 'severity_up', 'withdrawn', 'resolved', 'updated')),
  detail   TEXT,
  at       TEXT NOT NULL
);
CREATE INDEX entry_events_entry ON entry_events(entry_id);

CREATE TABLE triage (
  entry_id   INTEGER PRIMARY KEY REFERENCES entries(id) ON DELETE CASCADE,
  status     TEXT NOT NULL CHECK (status IN ('investigating', 'affected', 'not_affected', 'wont_fix')),
  note       TEXT,
  updated_by TEXT NOT NULL CHECK (updated_by IN ('human', 'agent')),
  updated_at TEXT NOT NULL
);

CREATE TABLE http_cache (
  url           TEXT PRIMARY KEY,
  etag          TEXT,
  last_modified TEXT,
  fetched_at    TEXT NOT NULL
);

CREATE TABLE rate_limits (
  host          TEXT PRIMARY KEY,
  remaining     INTEGER,
  limit_total   INTEGER,
  reset_at      TEXT,
  blocked_until TEXT,
  updated_at    TEXT NOT NULL
);

CREATE TABLE fetch_queue (
  repo_full_name  TEXT PRIMARY KEY,
  last_fetched_at TEXT,
  priority        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE sync_runs (
  id          INTEGER PRIMARY KEY,
  started_at  TEXT NOT NULL,
  finished_at TEXT,
  result      TEXT,
  requests    INTEGER NOT NULL DEFAULT 0,
  errors_json TEXT
);
