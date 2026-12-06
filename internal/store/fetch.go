package store

import (
	"context"
	"database/sql"
	"strings"
)

// FetchItem は fetch_queue の 1 件（依存先リポジトリ 1 つ）。
type FetchItem struct {
	// Repo は "owner/repo"。
	Repo string
	// HaveBody は前回 200 で取得した内容があるか（あれば ETag で条件付きで取得する）。
	HaveBody bool
	// URL はリダイレクト先として覚えた URL。空なら /repos/{owner}/{repo}/... を使う。
	URL string
}

// SyncFetchQueue は fetch_queue を、いま使っているパッケージの依存先リポジトリに合わせる。
// 未処理（pending）のものが残っていなければ、全件を未処理に戻して次の巡回を始める（newRound = true）。
// 未処理のものが残っていれば、前回の続きから処理する（設計 §10.2 の 4）。
func (s *Store) SyncFetchQueue(ctx context.Context) (newRound bool, err error) {
	err = s.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fetch_queue(repo_full_name, pending)
			 SELECT DISTINCT p.source_repo, 1 FROM packages p
			 WHERE p.source_repo IS NOT NULL
			   AND EXISTS (SELECT 1 FROM manifest_packages mp WHERE mp.package_id = p.id)
			 ON CONFLICT(repo_full_name) DO NOTHING`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM fetch_queue WHERE repo_full_name NOT IN (
			   SELECT p.source_repo FROM packages p
			   WHERE p.source_repo IS NOT NULL
			     AND EXISTS (SELECT 1 FROM manifest_packages mp WHERE mp.package_id = p.id))`); err != nil {
			return err
		}
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM fetch_queue WHERE pending = 1`).Scan(&pending); err != nil {
			return err
		}
		if pending == 0 {
			res, err := tx.ExecContext(ctx, `UPDATE fetch_queue SET pending = 1`)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			newRound = n > 0
		}
		return nil
	})
	return newRound, err
}

// PendingFetches は未処理の依存先リポジトリを、取得が古いもの（未取得を先）から順に返す。
func (s *Store) PendingFetches(ctx context.Context) ([]FetchItem, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT repo_full_name, body IS NOT NULL, COALESCE(url, '') FROM fetch_queue WHERE pending = 1
		 ORDER BY last_fetched_at IS NOT NULL, last_fetched_at, priority DESC, repo_full_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FetchItem
	for rows.Next() {
		var it FetchItem
		if err := rows.Scan(&it.Repo, &it.HaveBody, &it.URL); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// FinishFetch は取得を終えた（304、200、または取得できないと確定した）ことを記録する。
// setBody なら body で内容を置き換える（空文字なら消す）。
func (s *Store) FinishFetch(ctx context.Context, repo string, status int, setBody bool, body, errMsg string) error {
	q := `UPDATE fetch_queue SET pending = 0, last_fetched_at = ?, last_status = ?, last_error = ?`
	args := []any{Now(), status, nullStr(errMsg)}
	if setBody {
		q += `, body = ?`
		args = append(args, nullStr(body))
	}
	q += ` WHERE repo_full_name = ?`
	args = append(args, repo)
	_, err := s.DB.ExecContext(ctx, q, args...)
	return err
}

// SetFetchURL はリダイレクト先の URL を覚える。
func (s *Store) SetFetchURL(ctx context.Context, repo, url string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE fetch_queue SET url = ? WHERE repo_full_name = ?`, nullStr(url), repo)
	return err
}

// FetchFailed は一時的な失敗（通信の失敗、5xx など）を記録する。
// 前回の内容はそのまま使い、この巡回では処理済みにする（次の巡回でやり直す）。
// 回数制限で止まったものは呼ばずに未処理のまま残す。
func (s *Store) FetchFailed(ctx context.Context, repo, errMsg string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE fetch_queue SET pending = 0, last_error = ? WHERE repo_full_name = ?`, errMsg, repo)
	return err
}

// FetchBodies は依存先リポジトリごとの、最後に取得した advisory の一覧（JSON）を返す。
func (s *Store) FetchBodies(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT repo_full_name, body FROM fetch_queue WHERE body IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var repo, body string
		if err := rows.Scan(&repo, &body); err != nil {
			return nil, err
		}
		out[repo] = body
	}
	return out, rows.Err()
}

// FetchQueueStats は fetch_queue の件数。
type FetchQueueStats struct {
	Total   int
	Pending int
	// Failed は最後の取得でエラーになったもの。
	Failed int
	// WithStatus は取得したことがあるもの、NotModified はそのうち最後が 304 だったもの。
	WithStatus  int
	NotModified int
}

// FetchQueueStats は fetch_queue の件数を返す。
func (s *Store) FetchQueueStats(ctx context.Context) (FetchQueueStats, error) {
	var st FetchQueueStats
	err := s.DB.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(pending), 0), COALESCE(SUM(last_error IS NOT NULL), 0),
		   COALESCE(SUM(last_status IS NOT NULL), 0), COALESCE(SUM(last_status = 304), 0)
		 FROM fetch_queue`).
		Scan(&st.Total, &st.Pending, &st.Failed, &st.WithStatus, &st.NotModified)
	return st, err
}

// FetchError は取得でエラーになった依存先リポジトリ。
type FetchError struct {
	Repo  string
	Error string
}

// FetchErrors は最後の取得でエラーになった依存先リポジトリを返す。
func (s *Store) FetchErrors(ctx context.Context) ([]FetchError, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT repo_full_name, last_error FROM fetch_queue WHERE last_error IS NOT NULL ORDER BY repo_full_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FetchError
	for rows.Next() {
		var fe FetchError
		if err := rows.Scan(&fe.Repo, &fe.Error); err != nil {
			return nil, err
		}
		out = append(out, fe)
	}
	return out, rows.Err()
}

// PackageIDsByName は、いま使っているパッケージの ID を、エコシステム → 名前 で返す。
func (s *Store) PackageIDsByName(ctx context.Context) (map[string]map[string]int64, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT p.id, p.ecosystem, p.name FROM packages p
		 WHERE EXISTS (SELECT 1 FROM manifest_packages mp WHERE mp.package_id = p.id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int64{}
	for rows.Next() {
		var id int64
		var eco, name string
		if err := rows.Scan(&id, &eco, &name); err != nil {
			return nil, err
		}
		if out[eco] == nil {
			out[eco] = map[string]int64{}
		}
		out[eco][name] = id
	}
	return out, rows.Err()
}

// ReplaceRepoAdvisories はリポジトリ advisory を、advs の内容で置き換える。
// グローバル DB（OSV）から取り込み済みの advisory は OSV のものを使うので、置き換えない。
// 返り値は保存した件数。
func (s *Store) ReplaceRepoAdvisories(ctx context.Context, advs []Advisory) (int, error) {
	saved := 0
	err := s.InTx(ctx, func(tx *sql.Tx) error {
		osv := map[string]bool{}
		rows, err := tx.QueryContext(ctx, `SELECT vuln_id FROM advisories WHERE source = 'osv'`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			osv[id] = true
		}
		rows.Close()

		if _, err := tx.ExecContext(ctx,
			`DELETE FROM advisory_packages WHERE vuln_id IN (SELECT vuln_id FROM advisories WHERE source = 'repo_advisory')`); err != nil {
			return err
		}
		advStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO advisories(vuln_id, source, in_global_db, severity, summary, details, aliases,
			   published_at, modified_at, withdrawn_at, raw_json, repo_full_name, url)
			 VALUES(?, 'repo_advisory', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(vuln_id) DO UPDATE SET
			   in_global_db = excluded.in_global_db, severity = excluded.severity,
			   summary = excluded.summary, details = excluded.details, aliases = excluded.aliases,
			   published_at = excluded.published_at, modified_at = excluded.modified_at,
			   withdrawn_at = excluded.withdrawn_at, raw_json = excluded.raw_json,
			   repo_full_name = excluded.repo_full_name, url = excluded.url
			 WHERE advisories.source = 'repo_advisory'`)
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

		keep := map[string]bool{}
		for _, a := range advs {
			if osv[a.VulnID] || keep[a.VulnID] {
				continue
			}
			keep[a.VulnID] = true
			if _, err := advStmt.ExecContext(ctx, a.VulnID, boolInt(a.InGlobalDB), nullStr(a.Severity),
				nullStr(a.Summary), nullStr(a.Details), nullStr(a.Aliases),
				nullStr(a.PublishedAt), nullStr(a.ModifiedAt), nullStr(a.WithdrawnAt), a.RawJSON,
				nullStr(a.RepoFullName), nullStr(a.URL)); err != nil {
				return err
			}
			for _, p := range a.Packages {
				if _, err := apStmt.ExecContext(ctx, a.VulnID, p.PackageID, nullStr(p.VulnerableRange), nullStr(p.PatchedVersions)); err != nil {
					return err
				}
			}
			saved++
		}

		// 対象から外れたリポジトリ advisory を消す。エントリが参照しているものは、履歴のために残す。
		var drop []any
		rows, err = tx.QueryContext(ctx,
			`SELECT a.vuln_id FROM advisories a WHERE a.source = 'repo_advisory'
			   AND NOT EXISTS (SELECT 1 FROM entries e WHERE e.vuln_id = a.vuln_id)`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			if !keep[id] {
				drop = append(drop, id)
			}
		}
		rows.Close()
		for i := 0; i < len(drop); i += 500 {
			end := min(i+500, len(drop))
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM advisories WHERE vuln_id IN (`+strings.TrimSuffix(strings.Repeat("?,", end-i), ",")+`)`,
				drop[i:end]...); err != nil {
				return err
			}
		}
		return nil
	})
	return saved, err
}
