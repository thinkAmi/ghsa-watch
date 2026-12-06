package store

import (
	"context"
	"path"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/pubpkg"
)

// PublicPackage は依存先リポジトリを調べる対象のパッケージ（公開レジストリ由来と判定したもの）。
type PublicPackage struct {
	ID int64
	// Name は第三者への問い合わせに使える名前。
	Name       pubpkg.Name
	SourceRepo string
	Note       string
	ResolvedAt time.Time
}

// PublicPackages は、いま使っているパッケージのうち、第三者に名前を送ってよいものを返す（設計 §11.2 の 3）。
//   - どのマニフェストでも公開レジストリ由来と判定されている（1 つでも GIT / PATH や社内レジストリ由来なら除く）
//   - privacy.exclude_packages（excludes）に一致しない
//   - レジストリの規則に合う名前である
//
// pubpkg.Name を作るのはこの関数だけにする。
func (s *Store) PublicPackages(ctx context.Context, excludes []string) ([]PublicPackage, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT p.id, p.ecosystem, p.name, COALESCE(p.source_repo, ''), COALESCE(p.source_repo_note, ''),
		   COALESCE(p.source_repo_resolved_at, '')
		 FROM packages p
		 WHERE EXISTS (SELECT 1 FROM manifest_packages mp WHERE mp.package_id = p.id)
		   AND NOT EXISTS (SELECT 1 FROM manifest_packages mp WHERE mp.package_id = p.id AND mp.is_public = 0)
		 ORDER BY p.ecosystem, p.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PublicPackage
	for rows.Next() {
		var id int64
		var eco, name, repo, note, at string
		if err := rows.Scan(&id, &eco, &name, &repo, &note, &at); err != nil {
			return nil, err
		}
		if Excluded(name, excludes) {
			continue
		}
		n, err := pubpkg.New(eco, name)
		if err != nil {
			continue
		}
		out = append(out, PublicPackage{ID: id, Name: n, SourceRepo: repo, Note: note, ResolvedAt: ParseTime(at)})
	}
	return out, rows.Err()
}

// Excluded は privacy.exclude_packages のパターンに一致するかを返す。
func Excluded(name string, patterns []string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// SetSourceRepo は依存先リポジトリを調べた結果を記録する。repo が空なら特定できなかったことを、note に理由を書く。
func (s *Store) SetSourceRepo(ctx context.Context, packageID int64, repo, note string) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE packages SET source_repo = ?, source_repo_note = ?, source_repo_resolved_at = ? WHERE id = ?`,
		nullStr(repo), nullStr(note), Now(), packageID)
	return err
}
