package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/thinkAmi/ghsa-watch/internal/inventory"
)

// GetHTTPCache は httpc.CacheStore の実装。
func (s *Store) GetHTTPCache(ctx context.Context, url string) (etag, lastModified string, err error) {
	err = s.DB.QueryRowContext(ctx,
		`SELECT COALESCE(etag, ''), COALESCE(last_modified, '') FROM http_cache WHERE url = ?`, url,
	).Scan(&etag, &lastModified)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return etag, lastModified, err
}

// PutHTTPCache は httpc.CacheStore の実装。
func (s *Store) PutHTTPCache(ctx context.Context, url, etag, lastModified string) error {
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO http_cache(url, etag, last_modified, fetched_at) VALUES(?, ?, ?, ?)
		 ON CONFLICT(url) DO UPDATE SET etag = excluded.etag, last_modified = excluded.last_modified, fetched_at = excluded.fetched_at`,
		url, nullStr(etag), nullStr(lastModified), Now())
	return err
}

// Manifest は DB 上のマニフェスト。
type Manifest struct {
	ID          int64
	RepoID      int64
	Path        string
	Ecosystem   string
	ContentHash string
}

// Manifests はリポジトリのマニフェストを返す。
func (s *Store) Manifests(ctx context.Context, repoID int64) ([]Manifest, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, repo_id, path, ecosystem, content_hash FROM manifests WHERE repo_id = ? ORDER BY path`, repoID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Manifest
	for rows.Next() {
		var m Manifest
		if err := rows.Scan(&m.ID, &m.RepoID, &m.Path, &m.Ecosystem, &m.ContentHash); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ReplaceManifest はマニフェストの依存一覧を最新の内容で置き換える。
func (s *Store) ReplaceManifest(ctx context.Context, repoID int64, path, ecosystem, contentHash string, deps []inventory.Dep) error {
	return s.InTx(ctx, func(tx *sql.Tx) error {
		var manifestID int64
		err := tx.QueryRowContext(ctx,
			`INSERT INTO manifests(repo_id, path, ecosystem, content_hash, parsed_at) VALUES(?, ?, ?, ?, ?)
			 ON CONFLICT(repo_id, path) DO UPDATE SET ecosystem = excluded.ecosystem,
			   content_hash = excluded.content_hash, parsed_at = excluded.parsed_at
			 RETURNING id`, repoID, path, ecosystem, contentHash, Now()).Scan(&manifestID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM manifest_packages WHERE manifest_id = ?`, manifestID); err != nil {
			return err
		}
		pkgStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO packages(ecosystem, name, is_public) VALUES(?, ?, ?)
			 ON CONFLICT(ecosystem, name) DO UPDATE SET is_public = MAX(packages.is_public, excluded.is_public)
			 RETURNING id`)
		if err != nil {
			return err
		}
		defer pkgStmt.Close()
		mpStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO manifest_packages(manifest_id, package_id, version, is_direct, is_public) VALUES(?, ?, ?, ?, ?)
			 ON CONFLICT DO NOTHING`)
		if err != nil {
			return err
		}
		defer mpStmt.Close()
		for _, d := range deps {
			var pkgID int64
			if err := pkgStmt.QueryRowContext(ctx, d.Ecosystem, d.Name, boolInt(d.IsPublic)).Scan(&pkgID); err != nil {
				return err
			}
			var direct sql.NullInt64
			if d.IsDirect != nil {
				direct = sql.NullInt64{Int64: int64(boolInt(*d.IsDirect)), Valid: true}
			}
			if _, err := mpStmt.ExecContext(ctx, manifestID, pkgID, d.Version, direct, boolInt(d.IsPublic)); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteManifest はリポジトリから消えたマニフェストを削除する。
func (s *Store) DeleteManifest(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM manifests WHERE id = ?`, id)
	return err
}

// Package は DB 上のパッケージ。
type Package struct {
	ID            int64
	Ecosystem     string
	Name          string
	OSVSyncedETag string
}

// PackagesInUse は、いずれかのマニフェストで使われているパッケージを返す。
func (s *Store) PackagesInUse(ctx context.Context, ecosystem string) ([]Package, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT p.id, p.ecosystem, p.name, COALESCE(p.osv_synced_etag, '') FROM packages p
		 WHERE p.ecosystem = ? AND EXISTS (SELECT 1 FROM manifest_packages mp WHERE mp.package_id = p.id)
		 ORDER BY p.name`, ecosystem)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Package
	for rows.Next() {
		var p Package
		if err := rows.Scan(&p.ID, &p.Ecosystem, &p.Name, &p.OSVSyncedETag); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
