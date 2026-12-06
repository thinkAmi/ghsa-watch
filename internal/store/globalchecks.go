package store

import (
	"context"
	"time"
)

// GlobalChecked は GitHub のグローバル DB で掲載済みと確かめた GHSA ID を返す。
func (s *Store) GlobalChecked(ctx context.Context) (map[string]bool, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT vuln_id FROM global_checks WHERE in_global_db = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// GlobalCheckCandidates は、グローバル DB にあるかを問い合わせるリポジトリ advisory の GHSA ID を返す。
// まだ確かめていないものと、未掲載と確かめてから recheckBefore より前のもの。
func (s *Store) GlobalCheckCandidates(ctx context.Context, recheckBefore time.Time) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT a.vuln_id FROM advisories a LEFT JOIN global_checks g ON g.vuln_id = a.vuln_id
		 WHERE a.source = 'repo_advisory' AND a.in_global_db = 0
		   AND EXISTS (SELECT 1 FROM advisory_packages ap WHERE ap.vuln_id = a.vuln_id)
		   AND (g.vuln_id IS NULL OR (g.in_global_db = 0 AND g.checked_at < ?))
		 ORDER BY a.vuln_id`, FormatTime(recheckBefore))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SaveGlobalCheck はグローバル DB に問い合わせた結果を記録する。
func (s *Store) SaveGlobalCheck(ctx context.Context, vulnID string, inGlobal bool, typ string) error {
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO global_checks(vuln_id, in_global_db, type, checked_at) VALUES(?, ?, ?, ?)
		 ON CONFLICT(vuln_id) DO UPDATE SET in_global_db = excluded.in_global_db, type = excluded.type,
		   checked_at = excluded.checked_at`,
		vulnID, boolInt(inGlobal), nullStr(typ), Now())
	return err
}
