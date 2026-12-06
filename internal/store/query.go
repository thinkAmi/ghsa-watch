package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// EntryFilter は一覧の絞り込み条件。
type EntryFilter struct {
	// Repo はリポジトリの表示名、または "owner/repo"。
	Repo string
	// Folder はフォルダ名。
	Folder string
	// UnreadOnly なら未読だけ。
	UnreadOnly bool
	// IncludeResolved なら解消済みも含める。
	IncludeResolved bool
	// IncludeTriaged なら triage で not_affected / wont_fix にしたものも含める。
	IncludeTriaged bool
	// Kind は repo_only / global で絞る。
	Kind string
	// Untriaged なら triage がないもの（未判断）だけ。
	Untriaged bool
}

// EntrySummary は一覧の 1 行。
type EntrySummary struct {
	ID           int64
	RepoName     string
	FolderName   string
	VulnID       string
	Aliases      string
	Ecosystem    string
	PackageName  string
	Versions     string // 該当する（解消済みなら最後に該当した）バージョン
	Kind         string
	Status       string
	Severity     string
	Summary      string
	Unread       bool
	TriageStatus string
	Withdrawn    bool
	FirstSeenAt  string
	UpdatedAt    string
	ResolvedAt   string
	Patched      string
	// PublishedAt は advisory の公開日時（UTC、RFC 3339）。
	PublishedAt string
}

const entrySummarySelect = `SELECT e.id, r.name, f.name, e.vuln_id, COALESCE(a.aliases, ''), p.ecosystem, p.name,
	COALESCE((SELECT group_concat(DISTINCT el.version ORDER BY el.version) FROM entry_locations el
	   WHERE el.entry_id = e.id AND (el.affected = 1 OR e.status = 'resolved')), ''),
	e.kind, e.status, COALESCE(e.severity, ''), COALESCE(a.summary, ''), e.read_at IS NULL,
	COALESCE(t.status, ''), e.withdrawn_at IS NOT NULL, e.first_seen_at, e.updated_at, COALESCE(e.resolved_at, ''),
	COALESCE(ap.patched_versions, ''), COALESCE(a.published_at, '')
	FROM entries e
	JOIN repos r ON r.id = e.repo_id
	JOIN folders f ON f.id = r.folder_id
	JOIN packages p ON p.id = e.package_id
	JOIN advisories a ON a.vuln_id = e.vuln_id
	LEFT JOIN advisory_packages ap ON ap.vuln_id = e.vuln_id AND ap.package_id = e.package_id
	LEFT JOIN triage t ON t.entry_id = e.id`

func scanEntrySummary(sc interface{ Scan(...any) error }) (EntrySummary, error) {
	var s EntrySummary
	err := sc.Scan(&s.ID, &s.RepoName, &s.FolderName, &s.VulnID, &s.Aliases, &s.Ecosystem, &s.PackageName, &s.Versions,
		&s.Kind, &s.Status, &s.Severity, &s.Summary, &s.Unread, &s.TriageStatus, &s.Withdrawn,
		&s.FirstSeenAt, &s.UpdatedAt, &s.ResolvedAt, &s.Patched, &s.PublishedAt)
	return s, err
}

// ListEntries はエントリの一覧を、新しい順に返す。
func (s *Store) ListEntries(ctx context.Context, f EntryFilter) ([]EntrySummary, error) {
	var where []string
	var args []any
	if f.Repo != "" {
		where = append(where, `(r.name = ? OR (r.github_owner || '/' || r.github_repo) = ? COLLATE NOCASE)`)
		args = append(args, f.Repo, f.Repo)
	}
	if f.Folder != "" {
		where = append(where, `f.name = ?`)
		args = append(args, f.Folder)
	}
	if f.UnreadOnly {
		where = append(where, `e.read_at IS NULL`)
	}
	if !f.IncludeResolved {
		where = append(where, `e.status = 'open'`)
	}
	if !f.IncludeTriaged {
		where = append(where, `COALESCE(t.status, '') NOT IN ('not_affected', 'wont_fix')`)
	}
	if f.Kind != "" {
		where = append(where, `e.kind = ?`)
		args = append(args, f.Kind)
	}
	if f.Untriaged {
		where = append(where, `t.entry_id IS NULL`)
	}
	q := entrySummarySelect
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += ` ORDER BY e.updated_at DESC, COALESCE(a.published_at, '') DESC, e.id DESC`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EntrySummary
	for rows.Next() {
		e, err := scanEntrySummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RepoExists はリポジトリの表示名、または "owner/repo" が設定にあるかを返す。
func (s *Store) RepoExists(ctx context.Context, name string) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM repos r WHERE r.name = ? OR (r.github_owner || '/' || r.github_repo) = ? COLLATE NOCASE`,
		name, name).Scan(&n)
	return n > 0, err
}

// EntryLocation はエントリの場所。
type EntryLocation struct {
	ManifestPath string
	Version      string
	Affected     bool
}

// EntryEvent はエントリのイベント。
type EntryEvent struct {
	Event  string
	Detail string
	At     string
}

// EntryDetail はエントリの詳細。
type EntryDetail struct {
	EntrySummary
	Details         string
	VulnerableRange string
	ModifiedAt      string
	RawJSON         string
	TriageNote      string
	// TriageBy と TriageAt は triage を記録した主体（human / agent）と日時。
	TriageBy string
	TriageAt string
	// Source は advisory の取得元（osv / repo_advisory）、URL はリポジトリ advisory のページ。
	Source       string
	URL          string
	RepoFullName string
	Locations    []EntryLocation
	Events       []EntryEvent
}

// ErrNotFound は該当するエントリがない。
var ErrNotFound = errors.New("見つかりません")

// GetEntry はエントリの詳細を返す。
func (s *Store) GetEntry(ctx context.Context, id int64) (*EntryDetail, error) {
	row := s.DB.QueryRowContext(ctx, entrySummarySelect+` WHERE e.id = ?`, id)
	sum, err := scanEntrySummary(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("エントリ %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	d := &EntryDetail{EntrySummary: sum}
	err = s.DB.QueryRowContext(ctx,
		`SELECT COALESCE(a.details, ''), COALESCE(ap.vulnerable_range, ''),
		   COALESCE(a.modified_at, ''), a.raw_json, COALESCE(t.note, ''),
		   a.source, COALESCE(a.url, ''), COALESCE(a.repo_full_name, ''),
		   COALESCE(t.updated_by, ''), COALESCE(t.updated_at, '')
		 FROM entries e JOIN advisories a ON a.vuln_id = e.vuln_id
		 LEFT JOIN advisory_packages ap ON ap.vuln_id = e.vuln_id AND ap.package_id = e.package_id
		 LEFT JOIN triage t ON t.entry_id = e.id
		 WHERE e.id = ?`, id).Scan(&d.Details, &d.VulnerableRange, &d.ModifiedAt, &d.RawJSON, &d.TriageNote, &d.Source, &d.URL, &d.RepoFullName,
		&d.TriageBy, &d.TriageAt)
	if err != nil {
		return nil, err
	}

	rows, err := s.DB.QueryContext(ctx,
		`SELECT m.path, el.version, el.affected FROM entry_locations el JOIN manifests m ON m.id = el.manifest_id
		 WHERE el.entry_id = ? ORDER BY m.path, el.version`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var l EntryLocation
		if err := rows.Scan(&l.ManifestPath, &l.Version, &l.Affected); err != nil {
			rows.Close()
			return nil, err
		}
		d.Locations = append(d.Locations, l)
	}
	rows.Close()

	erows, err := s.DB.QueryContext(ctx,
		`SELECT event, COALESCE(detail, ''), at FROM entry_events WHERE entry_id = ? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer erows.Close()
	for erows.Next() {
		var ev EntryEvent
		if err := erows.Scan(&ev.Event, &ev.Detail, &ev.At); err != nil {
			return nil, err
		}
		d.Events = append(d.Events, ev)
	}
	return d, erows.Err()
}

// MarkRead はエントリを既読（unread が true なら未読）にする。存在しない ID はエラーにする。
func (s *Store) MarkRead(ctx context.Context, ids []int64, unread bool) error {
	return s.InTx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			var res sql.Result
			var err error
			if unread {
				res, err = tx.ExecContext(ctx, `UPDATE entries SET read_at = NULL WHERE id = ?`, id)
			} else {
				res, err = tx.ExecContext(ctx, `UPDATE entries SET read_at = COALESCE(read_at, ?) WHERE id = ?`, Now(), id)
			}
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return fmt.Errorf("エントリ %d: %w", id, ErrNotFound)
			}
		}
		return nil
	})
}

// MarkAllRead は絞り込み条件に合う未読のエントリをすべて既読にし、件数を返す。
func (s *Store) MarkAllRead(ctx context.Context, f EntryFilter) (int, error) {
	f.UnreadOnly = true
	entries, err := s.ListEntries(ctx, f)
	if err != nil {
		return 0, err
	}
	ids := make([]int64, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.ID)
	}
	return len(ids), s.MarkRead(ctx, ids, false)
}

// SyncRunRecord は sync の実行記録の内容。
type SyncRunRecord struct {
	Command      string
	Result       string
	Requests     int
	NotModified  int
	RequestsJSON string
	ErrorsJSON   string
	// Pending は処理しきれなかった依存先リポジトリの数（取得をしなかった場合は nil）。
	Pending *int
	// Limited は回数制限で取得を打ち切った理由。
	Limited string
}

// StartSyncRun は sync の実行記録を始める。
func (s *Store) StartSyncRun(ctx context.Context) (int64, error) {
	var id int64
	err := s.DB.QueryRowContext(ctx, `INSERT INTO sync_runs(started_at) VALUES(?) RETURNING id`, Now()).Scan(&id)
	return id, err
}

// FinishSyncRun は sync の実行記録を終える。
func (s *Store) FinishSyncRun(ctx context.Context, id int64, r SyncRunRecord) error {
	var pending sql.NullInt64
	if r.Pending != nil {
		pending = sql.NullInt64{Int64: int64(*r.Pending), Valid: true}
	}
	_, err := s.DB.ExecContext(ctx,
		`UPDATE sync_runs SET finished_at = ?, result = ?, requests = ?, errors_json = ?, command = ?,
		   requests_json = ?, not_modified = ?, pending = ?, limited = ? WHERE id = ?`,
		Now(), r.Result, r.Requests, nullStr(r.ErrorsJSON), nullStr(r.Command),
		nullStr(r.RequestsJSON), r.NotModified, pending, nullStr(r.Limited), id)
	return err
}

// SyncRun は sync の実行記録。
type SyncRun struct {
	ID          int64
	Command     string
	StartedAt   string
	FinishedAt  string
	Result      string
	Requests    int
	NotModified int
	Limited     string
	Errors      string
}

// LastSyncRun は最後に終わった実行記録を返す。なければ nil。
func (s *Store) LastSyncRun(ctx context.Context) (*SyncRun, error) {
	var r SyncRun
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, COALESCE(command, 'sync'), started_at, COALESCE(finished_at, ''), COALESCE(result, ''),
		   requests, not_modified, COALESCE(limited, ''), COALESCE(errors_json, '')
		 FROM sync_runs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1`).
		Scan(&r.ID, &r.Command, &r.StartedAt, &r.FinishedAt, &r.Result, &r.Requests, &r.NotModified, &r.Limited, &r.Errors)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// SourceRepoStats は依存先リポジトリの特定の状況。
type SourceRepoStats struct {
	// Found は特定できたパッケージ、NotFound は特定できなかったもの、Unchecked はまだ調べていないもの。
	Found     int
	NotFound  int
	Unchecked int
}

// UnresolvedPackage は依存先リポジトリを特定できていないパッケージ。
type UnresolvedPackage struct {
	Ecosystem string
	Name      string
	Note      string // 空ならまだ調べていない
}

// SourceRepoStats は、第三者に問い合わせてよいパッケージについて、依存先リポジトリの特定の状況を返す。
// unresolved が true なら、特定できていないパッケージの一覧も返す。
func (s *Store) SourceRepoStats(ctx context.Context, excludes []string) (SourceRepoStats, []UnresolvedPackage, error) {
	pkgs, err := s.PublicPackages(ctx, excludes)
	if err != nil {
		return SourceRepoStats{}, nil, err
	}
	var st SourceRepoStats
	var list []UnresolvedPackage
	for _, p := range pkgs {
		switch {
		case p.SourceRepo != "":
			st.Found++
		case p.ResolvedAt.IsZero():
			st.Unchecked++
			list = append(list, UnresolvedPackage{Ecosystem: p.Name.Ecosystem(), Name: p.Name.Name()})
		default:
			st.NotFound++
			list = append(list, UnresolvedPackage{Ecosystem: p.Name.Ecosystem(), Name: p.Name.Name(), Note: p.Note})
		}
	}
	return st, list, nil
}

// AdvisoryURL は advisory のページの URL を返す。リポジトリ advisory ならそのページ、
// GHSA なら GitHub Advisory Database、それ以外は osv.dev。
func (d *EntryDetail) AdvisoryURL() string {
	switch {
	case d.URL != "":
		return d.URL
	case strings.HasPrefix(d.VulnID, "GHSA-"):
		return "https://github.com/advisories/" + d.VulnID
	default:
		return "https://osv.dev/vulnerability/" + d.VulnID
	}
}
