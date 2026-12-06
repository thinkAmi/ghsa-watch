package store

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/thinkAmi/ghsa-watch/internal/config"
)

// Repo は DB 上の監視対象リポジトリ。
type Repo struct {
	ID            int64
	FolderID      int64
	FolderName    string
	SourceKey     string
	Name          string
	SourceType    string
	GitHubOwner   string
	GitHubRepo    string
	LocalPath     string
	Ref           string
	Fetch         bool
	DefaultBranch string
	HeadSHA       string
	LastSyncedAt  string
	LastError     string
}

// FullName は github 方式なら "owner/repo"、path 方式なら表示名を返す。
func (r Repo) FullName() string {
	if r.SourceType == string(config.SourceGitHub) {
		return r.GitHubOwner + "/" + r.GitHubRepo
	}
	return r.Name
}

// ApplyConfig は設定ファイルの内容を folders と repos に反映する。
// 設定ファイルから消えたリポジトリとフォルダは、エントリごと削除し、その表示名を返す。
func (s *Store) ApplyConfig(ctx context.Context, c *config.Config) (removed []string, err error) {
	err = s.InTx(ctx, func(tx *sql.Tx) error {
		keepFolders := map[int64]bool{}
		keepRepos := map[int64]bool{}

		// 表示名の UNIQUE 制約に引っかからないよう、先に消えたリポジトリを削除する。
		want := map[string]bool{}
		for _, f := range c.Folders {
			for _, r := range f.Repos {
				want[r.Key()] = true
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT id, source_key, name FROM repos`)
		if err != nil {
			return err
		}
		type old struct {
			id   int64
			key  string
			name string
		}
		var olds []old
		for rows.Next() {
			var o old
			if err := rows.Scan(&o.id, &o.key, &o.name); err != nil {
				rows.Close()
				return err
			}
			olds = append(olds, o)
		}
		rows.Close()
		for _, o := range olds {
			if want[o.key] {
				continue
			}
			if err := deleteRepo(ctx, tx, o.id); err != nil {
				return err
			}
			removed = append(removed, o.name)
		}
		// 表示名の入れ替えにも対応するため、一時的な名前にしておく。
		if _, err := tx.ExecContext(ctx, `UPDATE repos SET name = '#renaming#' || id`); err != nil {
			return err
		}

		for fi, f := range c.Folders {
			var folderID int64
			err := tx.QueryRowContext(ctx,
				`INSERT INTO folders(name, sort_order) VALUES(?, ?)
				 ON CONFLICT(name) DO UPDATE SET sort_order = excluded.sort_order
				 RETURNING id`, f.Name, fi).Scan(&folderID)
			if err != nil {
				return fmt.Errorf("フォルダ %q を保存できません: %w", f.Name, err)
			}
			keepFolders[folderID] = true

			for ri, r := range f.Repos {
				var repoID int64
				err := tx.QueryRowContext(ctx,
					`INSERT INTO repos(folder_id, source_key, name, source_type, github_owner, github_repo, local_path, ref, fetch, sort_order)
					 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
					 ON CONFLICT(source_key) DO UPDATE SET
					   folder_id = excluded.folder_id, name = excluded.name, source_type = excluded.source_type,
					   github_owner = excluded.github_owner, github_repo = excluded.github_repo,
					   local_path = excluded.local_path,
					   -- ref が変わったら読み直すため、HEAD を忘れる
					   head_sha = CASE WHEN repos.ref IS excluded.ref THEN repos.head_sha ELSE NULL END,
					   ref = excluded.ref, fetch = excluded.fetch, sort_order = excluded.sort_order
					 RETURNING id`,
					folderID, r.Key(), r.DisplayName(), string(r.Type()),
					nullStr(r.Owner()), nullStr(r.RepoName()), nullStr(r.Path), nullStr(r.Ref), boolInt(r.Fetch), ri,
				).Scan(&repoID)
				if err != nil {
					return fmt.Errorf("リポジトリ %q を保存できません: %w", r.DisplayName(), err)
				}
				keepRepos[repoID] = true
			}
		}

		frows, err := tx.QueryContext(ctx, `SELECT id FROM folders`)
		if err != nil {
			return err
		}
		var dropFolders []int64
		for frows.Next() {
			var id int64
			if err := frows.Scan(&id); err != nil {
				frows.Close()
				return err
			}
			if !keepFolders[id] {
				dropFolders = append(dropFolders, id)
			}
		}
		frows.Close()
		for _, id := range dropFolders {
			if _, err := tx.ExecContext(ctx, `DELETE FROM folders WHERE id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
	return removed, err
}

func deleteRepo(ctx context.Context, tx *sql.Tx, id int64) error {
	// manifest_packages は manifests の削除で消える。entries と関連は repos の削除で消える。
	_, err := tx.ExecContext(ctx, `DELETE FROM repos WHERE id = ?`, id)
	return err
}

const repoColumns = `r.id, r.folder_id, f.name, r.source_key, r.name, r.source_type,
	COALESCE(r.github_owner, ''), COALESCE(r.github_repo, ''), COALESCE(r.local_path, ''), COALESCE(r.ref, ''), r.fetch,
	COALESCE(r.default_branch, ''), COALESCE(r.head_sha, ''), COALESCE(r.last_synced_at, ''), COALESCE(r.last_error, '')`

func scanRepo(sc interface{ Scan(...any) error }) (Repo, error) {
	var r Repo
	var fetch int
	err := sc.Scan(&r.ID, &r.FolderID, &r.FolderName, &r.SourceKey, &r.Name, &r.SourceType,
		&r.GitHubOwner, &r.GitHubRepo, &r.LocalPath, &r.Ref, &fetch,
		&r.DefaultBranch, &r.HeadSHA, &r.LastSyncedAt, &r.LastError)
	r.Fetch = fetch != 0
	return r, err
}

// Repos は監視対象リポジトリを、フォルダと設定ファイルの順に返す。
func (s *Store) Repos(ctx context.Context) ([]Repo, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+repoColumns+`
		FROM repos r JOIN folders f ON f.id = r.folder_id
		ORDER BY f.sort_order, r.sort_order`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Repo
	for rows.Next() {
		r, err := scanRepo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpdateRepoState は棚卸しの結果（HEAD、デフォルトブランチ、エラー）を記録する。
func (s *Store) UpdateRepoState(ctx context.Context, id int64, defaultBranch, headSHA, lastError string) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE repos SET default_branch = COALESCE(?, default_branch), head_sha = ?, last_synced_at = ?, last_error = ? WHERE id = ?`,
		nullStr(defaultBranch), nullStr(headSHA), Now(), nullStr(lastError), id)
	return err
}

// SetRepoError はリポジトリ単位のエラーを記録する。HEAD は消して、次回に読み直す。
func (s *Store) SetRepoError(ctx context.Context, id int64, msg string) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE repos SET last_error = ?, head_sha = NULL, last_synced_at = ? WHERE id = ?`, msg, Now(), id)
	return err
}
