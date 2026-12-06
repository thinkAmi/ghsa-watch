// Package storetest は、テスト用にエントリの入った DB を作る。
package storetest

import (
	"context"
	"testing"

	"github.com/thinkAmi/ghsa-watch/internal/store"
)

// エントリの ID（Seed で作る順）。
const (
	// EntryRepoOnly は app_a の repo_only（未対応、未読、high）。
	EntryRepoOnly int64 = 1
	// EntryRead は app_a の global（未対応、既読、moderate）。
	EntryRead int64 = 2
	// EntryResolved は app_b の解消済み（未読、critical）。
	EntryResolved int64 = 3
	// EntryNotAffected は app_b の triage 済み（not_affected、未読、low）。
	EntryNotAffected int64 = 4
	// EntryOtherFolder は Node フォルダの web_c（未対応、未読、critical）。
	EntryOtherFolder int64 = 5
)

// Open は空の DB（:memory:）を開く。
func Open(t *testing.T) *store.Store { return OpenAt(t, ":memory:") }

// OpenAt は path の DB を開く。
func OpenAt(t *testing.T, path string) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// Seed は次のデータを入れた DB を返す。
//
//	Rails / app_a   #1 rack 3.0.9（repo_only、未読）、#2 nokogiri 1.16.5（既読）
//	Rails / app_b   #3 rack（解消済み、未読）、#4 nanoid（not_affected、未読）
//	Node  / web_c   #5 lodash（未読）
func Seed(t *testing.T) *store.Store { return SeedAt(t, ":memory:") }

// SeedAt は path の DB に、Seed と同じデータを入れる。
func SeedAt(t *testing.T, path string) *store.Store {
	t.Helper()
	st := OpenAt(t, path)
	ctx := context.Background()
	stmts := []string{
		`INSERT INTO folders(id, name, sort_order) VALUES (1, 'Rails', 0), (2, 'Node', 1)`,
		`INSERT INTO repos(id, folder_id, source_key, name, source_type, github_owner, github_repo, sort_order) VALUES
		   (1, 1, 'github:example/app_a', 'app_a', 'github', 'example', 'app_a', 0),
		   (2, 1, 'github:example/app_b', 'app_b', 'github', 'example', 'app_b', 1),
		   (3, 2, 'github:example/web_c', 'web_c', 'github', 'example', 'web_c', 0)`,
		`INSERT INTO manifests(id, repo_id, path, ecosystem, content_hash, parsed_at) VALUES
		   (1, 1, 'Gemfile.lock', 'RubyGems', 'h1', '2026-12-01T00:00:00Z'),
		   (2, 2, 'backend/Gemfile.lock', 'RubyGems', 'h2', '2026-12-01T00:00:00Z'),
		   (3, 2, 'frontend/yarn.lock', 'npm', 'h3', '2026-12-01T00:00:00Z'),
		   (4, 3, 'package-lock.json', 'npm', 'h4', '2026-12-01T00:00:00Z')`,
		`INSERT INTO packages(id, ecosystem, name, is_public) VALUES
		   (1, 'RubyGems', 'rack', 1), (2, 'RubyGems', 'nokogiri', 1), (3, 'npm', 'nanoid', 1), (4, 'npm', 'lodash', 1)`,
		`INSERT INTO advisories(vuln_id, source, in_global_db, severity, summary, details, aliases, published_at, modified_at, raw_json, repo_full_name, url) VALUES
		   ('GHSA-aaaa-aaaa-aaaa', 'repo_advisory', 0, 'high', 'rack のヘッダー処理の不具合', 'Details of <rack> issue.', 'CVE-2026-0001', '2026-12-03T00:00:00Z', '2026-12-03T00:00:00Z', '{"id":"GHSA-aaaa-aaaa-aaaa"}', 'rack/rack', 'https://github.com/rack/rack/security/advisories/GHSA-aaaa-aaaa-aaaa'),
		   ('GHSA-bbbb-bbbb-bbbb', 'osv', 1, 'moderate', 'nokogiri の XML 処理', 'nokogiri details', '', '2026-11-01T00:00:00Z', '2026-11-02T00:00:00Z', '{"id":"GHSA-bbbb-bbbb-bbbb"}', NULL, NULL),
		   ('GHSA-cccc-cccc-cccc', 'osv', 1, 'critical', 'rack の古い不具合', '', '', '2026-10-01T00:00:00Z', '2026-10-01T00:00:00Z', '{"id":"GHSA-cccc-cccc-cccc"}', NULL, NULL),
		   ('GHSA-dddd-dddd-dddd', 'osv', 1, 'low', 'nanoid の予測可能性', '', '', '2026-09-01T00:00:00Z', '2026-09-01T00:00:00Z', '{"id":"GHSA-dddd-dddd-dddd"}', NULL, NULL),
		   ('GHSA-eeee-eeee-eeee', 'osv', 1, 'critical', 'lodash のプロトタイプ汚染', '', '', '2026-08-01T00:00:00Z', '2026-08-01T00:00:00Z', '{"id":"GHSA-eeee-eeee-eeee"}', NULL, NULL)`,
		`INSERT INTO advisory_packages(vuln_id, package_id, vulnerable_range, patched_versions) VALUES
		   ('GHSA-aaaa-aaaa-aaaa', 1, '< 3.1.9', '3.1.9'),
		   ('GHSA-bbbb-bbbb-bbbb', 2, '< 1.16.8', '1.16.8'),
		   ('GHSA-cccc-cccc-cccc', 1, '< 3.0.0', '3.0.0'),
		   ('GHSA-dddd-dddd-dddd', 3, '< 3.3.8', '3.3.8'),
		   ('GHSA-eeee-eeee-eeee', 4, '< 4.17.21', '4.17.21')`,
		`INSERT INTO entries(id, repo_id, vuln_id, package_id, kind, status, severity, first_seen_at, updated_at, read_at, resolved_at) VALUES
		   (1, 1, 'GHSA-aaaa-aaaa-aaaa', 1, 'repo_only', 'open', 'high', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z', NULL, NULL),
		   (2, 1, 'GHSA-bbbb-bbbb-bbbb', 2, 'global', 'open', 'moderate', '2026-12-04T00:00:00Z', '2026-12-04T00:00:00Z', '2026-12-04T01:00:00Z', NULL),
		   (3, 2, 'GHSA-cccc-cccc-cccc', 1, 'global', 'resolved', 'critical', '2026-12-01T00:00:00Z', '2026-12-03T00:00:00Z', NULL, '2026-12-03T00:00:00Z'),
		   (4, 2, 'GHSA-dddd-dddd-dddd', 3, 'global', 'open', 'low', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z', NULL, NULL),
		   (5, 3, 'GHSA-eeee-eeee-eeee', 4, 'global', 'open', 'critical', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', NULL, NULL)`,
		`INSERT INTO entry_locations(entry_id, manifest_id, version, affected) VALUES
		   (1, 1, '3.0.9', 1), (2, 1, '1.16.5', 1), (3, 2, '2.2.8', 0), (4, 3, '3.3.6', 1), (5, 4, '4.17.20', 1)`,
		`INSERT INTO entry_events(entry_id, event, detail, at) VALUES
		   (1, 'created', 'rack 3.0.9（Gemfile.lock）', '2026-12-05T00:00:00Z'),
		   (3, 'created', 'rack 2.2.8', '2026-12-01T00:00:00Z'),
		   (3, 'resolved', 'rack 2.2.8 → 3.1.9', '2026-12-03T00:00:00Z')`,
		`INSERT INTO triage(entry_id, status, note, updated_by, updated_at) VALUES
		   (4, 'not_affected', '該当機能を使っていない', 'human', '2026-12-02T00:00:00Z')`,
	}
	for _, s := range stmts {
		if _, err := st.DB.ExecContext(ctx, s); err != nil {
			t.Fatalf("%v\n%s", err, s)
		}
	}
	return st
}
