package match

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/thinkAmi/ghsa-watch/internal/advisory"
)

// updater は §8.3 の規則でエントリを更新する。
type updater struct {
	tx      *sql.Tx
	now     string
	changes []Change
}

func (u *updater) event(ctx context.Context, entryID int64, k key, pkgName, event, detail string) error {
	if _, err := u.tx.ExecContext(ctx,
		`INSERT INTO entry_events(entry_id, event, detail, at) VALUES(?, ?, ?, ?)`,
		entryID, event, detail, u.now); err != nil {
		return err
	}
	u.changes = append(u.changes, Change{EntryID: entryID, RepoID: k.RepoID, VulnID: k.VulnID, PackageName: pkgName, Event: event, Detail: detail})
	return nil
}

func (u *updater) replaceLocations(ctx context.Context, entryID int64, locs []Location) error {
	if _, err := u.tx.ExecContext(ctx, `DELETE FROM entry_locations WHERE entry_id = ?`, entryID); err != nil {
		return err
	}
	for _, l := range locs {
		aff := 0
		if l.Affected {
			aff = 1
		}
		if _, err := u.tx.ExecContext(ctx,
			`INSERT INTO entry_locations(entry_id, manifest_id, version, affected) VALUES(?, ?, ?, ?)
			 ON CONFLICT DO NOTHING`, entryID, l.ManifestID, l.Version, aff); err != nil {
			return err
		}
	}
	return nil
}

func (u *updater) apply(ctx context.Context, k key, d *desiredEntry, e *existingEntry) error {
	affected := d.anyAffected()

	if e == nil {
		// 新たに該当した。取り下げ済みの advisory では作らない。
		if !affected || d.WithdrawnAt != "" {
			return nil
		}
		var id int64
		err := u.tx.QueryRowContext(ctx,
			`INSERT INTO entries(repo_id, vuln_id, package_id, kind, status, severity, first_seen_at, updated_at)
			 VALUES(?, ?, ?, ?, 'open', ?, ?, ?) RETURNING id`,
			k.RepoID, k.VulnID, k.PackageID, d.Kind, d.Severity, u.now, u.now).Scan(&id)
		if err != nil {
			return err
		}
		if err := u.replaceLocations(ctx, id, d.Locations); err != nil {
			return err
		}
		return u.event(ctx, id, k, d.PackageName, "created", describeAffected(d.PackageName, d.Locations))
	}

	unread := false
	status := e.Status
	resolvedAt := sql.NullString{}
	type ev struct{ name, detail string }
	var evs []ev

	if e.Kind == "repo_only" && d.Kind == "global" {
		evs = append(evs, ev{"promoted", "グローバル DB に掲載されました"})
		unread = true
	}

	switch {
	case affected && e.Status == "resolved":
		status = "open"
		evs = append(evs, ev{"reopened", describeAffected(d.PackageName, d.Locations)})
		unread = true
	case affected:
		if detail := describeVersionChange(d.PackageName, e.Locations, d.Locations); detail != "" {
			evs = append(evs, ev{"updated", detail})
		}
	case e.Status == "open":
		status = "resolved"
		resolvedAt = sql.NullString{String: u.now, Valid: true}
		// 該当していた場所が、どう変わったかだけを書く。
		wasAffected := affectedOnly(e.Locations)
		paths := uniquePaths(wasAffected)
		var now []Location
		for _, l := range d.Locations {
			if slices.Contains(paths, l.ManifestPath) {
				now = append(now, l)
			}
		}
		detail := describeVersionChange(d.PackageName, wasAffected, now)
		if detail == "" {
			detail = d.PackageName + " が影響範囲から外れました"
		}
		evs = append(evs, ev{"resolved", detail})
	}

	if status == "open" && advisory.SeverityRank(d.Severity) > advisory.SeverityRank(e.Severity) && e.Severity != "" {
		evs = append(evs, ev{"severity_up", fmt.Sprintf("%s → %s", e.Severity, d.Severity)})
		unread = true
	}
	withdrawnAt := e.WithdrawnAt
	if d.WithdrawnAt != "" && e.WithdrawnAt == "" {
		withdrawnAt = d.WithdrawnAt
		if status == "open" {
			evs = append(evs, ev{"withdrawn", "advisory が取り下げられました"})
			unread = true
		}
	}

	setResolved := "resolved_at"
	if status == "open" {
		setResolved = "NULL"
	} else if resolvedAt.Valid {
		setResolved = "?"
	}
	q := `UPDATE entries SET kind = ?, status = ?, severity = ?, withdrawn_at = ?, resolved_at = ` + setResolved
	args := []any{d.Kind, status, d.Severity, nullIfEmpty(withdrawnAt)}
	if setResolved == "?" {
		args = append(args, resolvedAt)
	}
	if len(evs) > 0 {
		q += `, updated_at = ?`
		args = append(args, u.now)
	}
	if unread {
		q += `, read_at = NULL`
	}
	q += ` WHERE id = ?`
	args = append(args, e.ID)
	if _, err := u.tx.ExecContext(ctx, q, args...); err != nil {
		return err
	}
	if err := u.replaceLocations(ctx, e.ID, d.Locations); err != nil {
		return err
	}
	for _, x := range evs {
		if err := u.event(ctx, e.ID, k, d.PackageName, x.name, x.detail); err != nil {
			return err
		}
	}
	return nil
}

// drop は照合の対象から外れたエントリ（依存から外れたなど）を解消にする。
func (u *updater) drop(ctx context.Context, e *existingEntry) error {
	if e.Status != "open" {
		return nil
	}
	if _, err := u.tx.ExecContext(ctx,
		`UPDATE entries SET status = 'resolved', resolved_at = ?, updated_at = ? WHERE id = ?`, u.now, u.now, e.ID); err != nil {
		return err
	}
	paths := uniquePaths(e.Locations)
	detail := e.PackageName + " が依存から外れました"
	if len(paths) > 0 {
		detail += "（" + strings.Join(paths, ", ") + "）"
	}
	return u.event(ctx, e.ID, e.Key, e.PackageName, "resolved", detail)
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func affectedOnly(locs []Location) []Location {
	var out []Location
	for _, l := range locs {
		if l.Affected {
			out = append(out, l)
		}
	}
	return out
}

func uniquePaths(locs []Location) []string {
	var paths []string
	for _, l := range locs {
		if !slices.Contains(paths, l.ManifestPath) {
			paths = append(paths, l.ManifestPath)
		}
	}
	sort.Strings(paths)
	return paths
}

// describeAffected は "rack 3.0.9（rails_backend/Gemfile.lock ほか 2 か所）" の形の説明を返す。
// 同じバージョンの場所はまとめる。
func describeAffected(pkg string, locs []Location) string {
	byVersion := map[string][]string{}
	var versions []string
	for _, l := range affectedOnly(locs) {
		if _, ok := byVersion[l.Version]; !ok {
			versions = append(versions, l.Version)
		}
		if !slices.Contains(byVersion[l.Version], l.ManifestPath) {
			byVersion[l.Version] = append(byVersion[l.Version], l.ManifestPath)
		}
	}
	sort.Strings(versions)
	var parts []string
	for _, v := range versions {
		paths := byVersion[v]
		sort.Strings(paths)
		where := paths[0]
		if len(paths) > 1 {
			where = fmt.Sprintf("%s ほか %d か所", paths[0], len(paths)-1)
		}
		parts = append(parts, fmt.Sprintf("%s %s（%s）", pkg, v, where))
	}
	return strings.Join(parts, "; ")
}

// describeVersionChange はマニフェストごとのバージョンの変化を説明する。変化がなければ空文字。
// 例: "rack 3.0.9 → 3.1.9（rails_backend/Gemfile.lock）"
func describeVersionChange(pkg string, oldLocs, newLocs []Location) string {
	paths := uniquePaths(append(slices.Clone(oldLocs), newLocs...))
	var parts []string
	for _, p := range paths {
		ov := versionsAt(oldLocs, p, false)
		nv := versionsAt(newLocs, p, false)
		if slices.Equal(ov, nv) {
			continue
		}
		switch {
		case len(ov) == 0:
			parts = append(parts, fmt.Sprintf("%s %s が追加（%s）", pkg, strings.Join(nv, ", "), p))
		case len(nv) == 0:
			parts = append(parts, fmt.Sprintf("%s %s が外れた（%s）", pkg, strings.Join(ov, ", "), p))
		default:
			parts = append(parts, fmt.Sprintf("%s %s → %s（%s）", pkg, strings.Join(ov, ", "), strings.Join(nv, ", "), p))
		}
	}
	return strings.Join(parts, "; ")
}

func versionsAt(locs []Location, path string, onlyAffected bool) []string {
	var vs []string
	for _, l := range locs {
		if l.ManifestPath == path && (!onlyAffected || l.Affected) && !slices.Contains(vs, l.Version) {
			vs = append(vs, l.Version)
		}
	}
	sort.Strings(vs)
	return vs
}
