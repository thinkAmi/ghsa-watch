package store

import (
	"context"
	"database/sql"
	"strings"
)

// Advisory は DB 上の advisory。
type Advisory struct {
	VulnID      string
	Source      string
	InGlobalDB  bool
	Severity    string
	Summary     string
	Details     string
	Aliases     string
	PublishedAt string
	ModifiedAt  string
	WithdrawnAt string
	RawJSON     string
	// RepoFullName は source = repo_advisory のときの取得元リポジトリ（owner/repo）。
	RepoFullName string
	// URL は画面や CLI に出す URL（リポジトリ advisory のページ）。
	URL      string
	Packages []AdvisoryPackage
}

// AdvisoryPackage は advisory が影響するパッケージ 1 つ。
type AdvisoryPackage struct {
	PackageID       int64
	VulnerableRange string
	PatchedVersions string
}

// SaveOSVAdvisories は OSV から取り込んだ advisory を保存し、対象パッケージに取り込み済みの印を付ける。
// packageIDs は今回読んだパッケージ。これらについては、advisory_packages を今回の結果で置き換える。
func (s *Store) SaveOSVAdvisories(ctx context.Context, advs []Advisory, packageIDs []int64, version string) error {
	return s.InTx(ctx, func(tx *sql.Tx) error {
		// 今回読んだパッケージの OSV 由来の対応を一度消す（advisory から外れた場合に備える）。
		delStmt, err := tx.PrepareContext(ctx,
			`DELETE FROM advisory_packages WHERE package_id = ?
			   AND vuln_id IN (SELECT vuln_id FROM advisories WHERE source = 'osv')`)
		if err != nil {
			return err
		}
		defer delStmt.Close()
		markStmt, err := tx.PrepareContext(ctx, `UPDATE packages SET osv_synced_etag = ? WHERE id = ?`)
		if err != nil {
			return err
		}
		defer markStmt.Close()
		for _, id := range packageIDs {
			if _, err := delStmt.ExecContext(ctx, id); err != nil {
				return err
			}
			if _, err := markStmt.ExecContext(ctx, version, id); err != nil {
				return err
			}
		}

		// リポジトリ advisory としてあったものがグローバル DB に入った場合は、OSV の内容で置き換える。
		// リポジトリ advisory 側の対象パッケージは消しておく（OSV の対象パッケージで入れ直す）。
		promoteStmt, err := tx.PrepareContext(ctx,
			`DELETE FROM advisory_packages WHERE vuln_id = ?
			   AND EXISTS (SELECT 1 FROM advisories WHERE vuln_id = ? AND source = 'repo_advisory')`)
		if err != nil {
			return err
		}
		defer promoteStmt.Close()
		advStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO advisories(vuln_id, source, in_global_db, severity, summary, details, aliases,
			   published_at, modified_at, withdrawn_at, raw_json)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(vuln_id) DO UPDATE SET
			   source = excluded.source, in_global_db = excluded.in_global_db, severity = excluded.severity,
			   summary = excluded.summary, details = excluded.details, aliases = excluded.aliases,
			   published_at = excluded.published_at, modified_at = excluded.modified_at,
			   withdrawn_at = excluded.withdrawn_at, raw_json = excluded.raw_json,
			   repo_full_name = NULL, url = NULL`)
		if err != nil {
			return err
		}
		defer advStmt.Close()
		apStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO advisory_packages(vuln_id, package_id, vulnerable_range, patched_versions) VALUES(?, ?, ?, ?)
			 ON CONFLICT(vuln_id, package_id) DO UPDATE SET
			   vulnerable_range = excluded.vulnerable_range, patched_versions = excluded.patched_versions`)
		if err != nil {
			return err
		}
		defer apStmt.Close()

		for _, a := range advs {
			if _, err := promoteStmt.ExecContext(ctx, a.VulnID, a.VulnID); err != nil {
				return err
			}
			if _, err := advStmt.ExecContext(ctx, a.VulnID, a.Source, boolInt(a.InGlobalDB), nullStr(a.Severity),
				nullStr(a.Summary), nullStr(a.Details), nullStr(a.Aliases),
				nullStr(a.PublishedAt), nullStr(a.ModifiedAt), nullStr(a.WithdrawnAt), a.RawJSON); err != nil {
				return err
			}
			for _, p := range a.Packages {
				if _, err := apStmt.ExecContext(ctx, a.VulnID, p.PackageID, nullStr(p.VulnerableRange), nullStr(p.PatchedVersions)); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// MatchInput は照合 1 件分の入力（あるリポジトリの、ある依存と、それに対応する advisory）。
type MatchInput struct {
	RepoID       int64
	ManifestID   int64
	ManifestPath string
	PackageID    int64
	Ecosystem    string
	PackageName  string
	Version      string
	VulnID       string
	Severity     string
	WithdrawnAt  string
	InGlobalDB   bool
	PatchedVers  string
	// Source は osv か repo_advisory。
	Source string
	// VulnerableRange は repo_advisory の影響範囲（">= 1.0, < 1.2.3" を " || " でつないだもの）。
	VulnerableRange string
}

// MatchInputs はリポジトリの依存と advisory の組をすべて返す。repoIDs が空なら全リポジトリ。
func (s *Store) MatchInputs(ctx context.Context, repoIDs []int64) ([]MatchInput, error) {
	q := `SELECT m.repo_id, m.id, m.path, p.id, p.ecosystem, p.name, mp.version,
	        a.vuln_id, COALESCE(a.severity, ''), COALESCE(a.withdrawn_at, ''), a.in_global_db,
	        COALESCE(ap.patched_versions, ''), a.source, COALESCE(ap.vulnerable_range, '')
	      FROM manifest_packages mp
	      JOIN manifests m ON m.id = mp.manifest_id
	      JOIN packages p ON p.id = mp.package_id
	      JOIN advisory_packages ap ON ap.package_id = p.id
	      JOIN advisories a ON a.vuln_id = ap.vuln_id`
	var args []any
	if len(repoIDs) > 0 {
		q += ` WHERE m.repo_id IN (` + placeholders(len(repoIDs)) + `)`
		for _, id := range repoIDs {
			args = append(args, id)
		}
	}
	q += ` ORDER BY m.repo_id, a.vuln_id, p.id, m.id, mp.version`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MatchInput
	for rows.Next() {
		var mi MatchInput
		var inGlobal int
		if err := rows.Scan(&mi.RepoID, &mi.ManifestID, &mi.ManifestPath, &mi.PackageID, &mi.Ecosystem, &mi.PackageName,
			&mi.Version, &mi.VulnID, &mi.Severity, &mi.WithdrawnAt, &inGlobal, &mi.PatchedVers, &mi.Source, &mi.VulnerableRange); err != nil {
			return nil, err
		}
		mi.InGlobalDB = inGlobal != 0
		out = append(out, mi)
	}
	return out, rows.Err()
}

// AdvisoryJSON は advisory の生 JSON を返す。
func (s *Store) AdvisoryJSON(ctx context.Context, vulnIDs []string) (map[string]string, error) {
	out := map[string]string{}
	const chunk = 500
	for i := 0; i < len(vulnIDs); i += chunk {
		end := min(i+chunk, len(vulnIDs))
		args := make([]any, 0, end-i)
		for _, id := range vulnIDs[i:end] {
			args = append(args, id)
		}
		rows, err := s.DB.QueryContext(ctx,
			`SELECT vuln_id, raw_json FROM advisories WHERE vuln_id IN (`+placeholders(end-i)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, raw string
			if err := rows.Scan(&id, &raw); err != nil {
				rows.Close()
				return nil, err
			}
			out[id] = raw
		}
		rows.Close()
	}
	return out, nil
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.Repeat("?,", n-1) + "?"
}
