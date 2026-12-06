package store

import (
	"context"
	"database/sql"
	"fmt"
)

// TriageStatuses は triage の状態（設計 §8.4）。「なし（未判断）」は triage の行がないことで表す。
var TriageStatuses = []string{"investigating", "affected", "not_affected", "wont_fix"}

// TriageUpdaters は triage を記録した主体。
var TriageUpdaters = []string{"human", "agent"}

// ValidTriageStatus は triage の状態として正しいかを返す。
func ValidTriageStatus(s string) bool { return contains(TriageStatuses, s) }

// ValidTriageUpdater は triage を記録した主体として正しいかを返す。
func ValidTriageUpdater(s string) bool { return contains(TriageUpdaters, s) }

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// SetTriage はエントリの triage を記録する。note が nil なら、記録済みのメモをそのまま残す。
func (s *Store) SetTriage(ctx context.Context, id int64, status string, note *string, by string) error {
	if !ValidTriageStatus(status) {
		return fmt.Errorf("triage の状態が正しくありません: %q", status)
	}
	if !ValidTriageUpdater(by) {
		return fmt.Errorf("triage の記録者が正しくありません: %q", by)
	}
	return s.InTx(ctx, func(tx *sql.Tx) error {
		if err := entryExists(ctx, tx, id); err != nil {
			return err
		}
		keepNote := note == nil
		var n sql.NullString
		if note != nil {
			n = nullStr(*note)
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO triage(entry_id, status, note, updated_by, updated_at) VALUES(?, ?, ?, ?, ?)
			 ON CONFLICT(entry_id) DO UPDATE SET
			   status = excluded.status,
			   note = CASE WHEN ? THEN triage.note ELSE excluded.note END,
			   updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			id, status, n, by, Now(), keepNote)
		return err
	})
}

// ClearTriage はエントリの triage を消して「なし（未判断）」に戻す。消したかどうかを返す。
func (s *Store) ClearTriage(ctx context.Context, id int64) (bool, error) {
	var cleared bool
	err := s.InTx(ctx, func(tx *sql.Tx) error {
		if err := entryExists(ctx, tx, id); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM triage WHERE entry_id = ?`, id)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		cleared = n > 0
		return nil
	})
	return cleared, err
}

func entryExists(ctx context.Context, q Queryer, id int64) error {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM entries WHERE id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("エントリ %d: %w", id, ErrNotFound)
	}
	return nil
}

// RepoCount はリポジトリごとのエントリの件数。
// 「未対応」は、解消しておらず、triage で影響なし・対応しないにしていないもの（設計 §12.4）。
type RepoCount struct {
	FolderName   string
	RepoID       int64
	RepoName     string
	LastSyncedAt string
	LastError    string
	// Open は未対応、Unread は未対応かつ未読（画面の未読数）。
	Open   int
	Unread int
	// UnreadRepoOnly と UnreadGlobal は Unread の種類別の内訳。
	UnreadRepoOnly int
	UnreadGlobal   int
	// Untriaged は未対応のうち、triage がないもの（未判断）。
	Untriaged int
}

// RepoCounts は監視対象リポジトリごとの件数を、フォルダと設定ファイルの順に返す。
func (s *Store) RepoCounts(ctx context.Context) ([]RepoCount, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT f.name, r.id, r.name, COALESCE(r.last_synced_at, ''), COALESCE(r.last_error, ''),
		  COUNT(e.id),
		  COALESCE(SUM(e.id IS NOT NULL AND e.read_at IS NULL), 0),
		  COALESCE(SUM(e.id IS NOT NULL AND e.read_at IS NULL AND e.kind = 'repo_only'), 0),
		  COALESCE(SUM(e.id IS NOT NULL AND e.read_at IS NULL AND e.kind = 'global'), 0),
		  COALESCE(SUM(e.id IS NOT NULL AND t.entry_id IS NULL), 0)
		FROM repos r
		JOIN folders f ON f.id = r.folder_id
		LEFT JOIN entries e ON e.repo_id = r.id AND e.status = 'open'
		  AND NOT EXISTS (SELECT 1 FROM triage x WHERE x.entry_id = e.id AND x.status IN ('not_affected', 'wont_fix'))
		LEFT JOIN triage t ON t.entry_id = e.id
		GROUP BY r.id
		ORDER BY f.sort_order, r.sort_order`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RepoCount
	for rows.Next() {
		var c RepoCount
		if err := rows.Scan(&c.FolderName, &c.RepoID, &c.RepoName, &c.LastSyncedAt, &c.LastError,
			&c.Open, &c.Unread, &c.UnreadRepoOnly, &c.UnreadGlobal, &c.Untriaged); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
