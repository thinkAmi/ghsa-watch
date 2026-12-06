// Package match は依存と advisory をバージョン範囲で照合し、エントリを作成・更新する（設計 §8）。
package match

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/google/osv-scalibr/enricher/vulnmatch/osvlocal"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/purl"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/proto"

	"github.com/thinkAmi/ghsa-watch/internal/advisory"
	"github.com/thinkAmi/ghsa-watch/internal/inventory"
	"github.com/thinkAmi/ghsa-watch/internal/store"
)

// Location はエントリの場所 1 つ（マニフェストとバージョン）。
type Location struct {
	ManifestID   int64
	ManifestPath string
	Version      string
	Affected     bool
}

// Change はエントリの変化 1 つ。sync の結果表示に使う。
type Change struct {
	EntryID     int64
	RepoID      int64
	VulnID      string
	PackageName string
	Event       string
	Detail      string
}

// Result は照合の結果。
type Result struct {
	Changes []Change
}

// Count は event ごとの件数を返す。
func (r Result) Count(event string) int {
	n := 0
	for _, c := range r.Changes {
		if c.Event == event {
			n++
		}
	}
	return n
}

// errDryRun はドライランでトランザクションを取り消すための値。
var errDryRun = errors.New("dry run")

// Run は照合してエントリを更新する。repoIDs が空なら全リポジトリ。dryRun なら DB を変えない。
func Run(ctx context.Context, st *store.Store, repoIDs []int64, dryRun bool) (Result, error) {
	inputs, err := st.MatchInputs(ctx, repoIDs)
	if err != nil {
		return Result{}, err
	}
	desired, err := evaluate(ctx, st, inputs)
	if err != nil {
		return Result{}, err
	}

	var res Result
	err = st.InTx(ctx, func(tx *sql.Tx) error {
		existing, err := loadEntries(ctx, tx, repoIDs)
		if err != nil {
			return err
		}
		u := &updater{tx: tx, now: store.Now()}
		keys := make([]key, 0, len(desired))
		for k := range desired {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i].less(keys[j]) })
		for _, k := range keys {
			d := desired[k]
			e := existing[k]
			delete(existing, k)
			if err := u.apply(ctx, k, d, e); err != nil {
				return err
			}
		}
		// 照合の対象から外れたエントリ（依存から外れた、advisory の対象から外れた）
		rest := make([]key, 0, len(existing))
		for k := range existing {
			rest = append(rest, k)
		}
		sort.Slice(rest, func(i, j int) bool { return rest[i].less(rest[j]) })
		for _, k := range rest {
			if err := u.drop(ctx, existing[k]); err != nil {
				return err
			}
		}
		res.Changes = u.changes
		if dryRun {
			return errDryRun
		}
		return nil
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	return res, err
}

type key struct {
	RepoID    int64
	VulnID    string
	PackageID int64
}

func (a key) less(b key) bool {
	if a.RepoID != b.RepoID {
		return a.RepoID < b.RepoID
	}
	if a.VulnID != b.VulnID {
		return a.VulnID < b.VulnID
	}
	return a.PackageID < b.PackageID
}

type desiredEntry struct {
	PackageName string
	Severity    string
	WithdrawnAt string
	Kind        string
	PatchedVers string
	Locations   []Location
}

func (d *desiredEntry) anyAffected() bool {
	for _, l := range d.Locations {
		if l.Affected {
			return true
		}
	}
	return false
}

// evaluate は依存ごとに、advisory の影響範囲に入っているかを osv-scalibr の osvlocal で判定する。
func evaluate(ctx context.Context, st *store.Store, inputs []store.MatchInput) (map[key]*desiredEntry, error) {
	ids := map[string]bool{}
	for _, in := range inputs {
		if in.Source != "repo_advisory" {
			ids[in.VulnID] = true
		}
	}
	idList := make([]string, 0, len(ids))
	for id := range ids {
		idList = append(idList, id)
	}
	raws, err := st.AdvisoryJSON(ctx, idList)
	if err != nil {
		return nil, err
	}
	vulns := map[string]*osvpb.Vulnerability{}
	for id, raw := range raws {
		v, err := advisory.UnmarshalOSV([]byte(raw))
		if err != nil {
			return nil, fmt.Errorf("%s を読めません: %w", id, err)
		}
		// osvlocal は取り下げ済みの advisory を除外する。取り下げも「変化」として知らせたいので、
		// 判定のときだけ取り下げの印を外す。
		if v.GetWithdrawn() != nil {
			v = proto.Clone(v).(*osvpb.Vulnerability)
			v.Withdrawn = nil
		}
		vulns[id] = v
	}

	out := map[key]*desiredEntry{}
	for _, in := range inputs {
		v := vulns[in.VulnID]
		if v == nil && in.Source != "repo_advisory" {
			continue
		}
		k := key{in.RepoID, in.VulnID, in.PackageID}
		d := out[k]
		if d == nil {
			kind := "global"
			if !in.InGlobalDB {
				kind = "repo_only"
			}
			d = &desiredEntry{PackageName: in.PackageName, Severity: in.Severity, WithdrawnAt: in.WithdrawnAt, Kind: kind, PatchedVers: in.PatchedVers}
			out[k] = d
		}
		var affected bool
		if in.Source == "repo_advisory" {
			// リポジトリ advisory は vulnerable_version_range を自前で読む（設計 §8.1）。
			// 読めない範囲やバージョンは、見落とさないよう該当とみなす。
			ok, err := rangeAffects(in.VulnerableRange, in.Ecosystem, in.Version)
			affected = ok || err != nil
		} else {
			pkg := &extractor.Package{Name: in.PackageName, Version: in.Version, PURLType: purlType(in.Ecosystem)}
			affected = len(osvlocal.VulnerabilitiesAffectingPackage([]*osvpb.Vulnerability{v}, pkg)) > 0
		}
		d.Locations = append(d.Locations, Location{ManifestID: in.ManifestID, ManifestPath: in.ManifestPath, Version: in.Version, Affected: affected})
	}
	return out, nil
}

func purlType(eco string) string {
	switch eco {
	case inventory.EcosystemRubyGems:
		return purl.TypeGem
	case inventory.EcosystemNPM:
		return purl.TypeNPM
	}
	return ""
}

type existingEntry struct {
	ID          int64
	Key         key
	PackageName string
	Kind        string
	Status      string
	Severity    string
	WithdrawnAt string
	Locations   []Location
}

func loadEntries(ctx context.Context, tx *sql.Tx, repoIDs []int64) (map[key]*existingEntry, error) {
	q := `SELECT e.id, e.repo_id, e.vuln_id, e.package_id, p.name, e.kind, e.status,
	        COALESCE(e.severity, ''), COALESCE(e.withdrawn_at, '')
	      FROM entries e JOIN packages p ON p.id = e.package_id`
	var args []any
	if len(repoIDs) > 0 {
		q += ` WHERE e.repo_id IN (` + strings.TrimSuffix(strings.Repeat("?,", len(repoIDs)), ",") + `)`
		for _, id := range repoIDs {
			args = append(args, id)
		}
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	out := map[key]*existingEntry{}
	byID := map[int64]*existingEntry{}
	for rows.Next() {
		e := &existingEntry{}
		if err := rows.Scan(&e.ID, &e.Key.RepoID, &e.Key.VulnID, &e.Key.PackageID, &e.PackageName, &e.Kind, &e.Status, &e.Severity, &e.WithdrawnAt); err != nil {
			rows.Close()
			return nil, err
		}
		out[e.Key] = e
		byID[e.ID] = e
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	lrows, err := tx.QueryContext(ctx,
		`SELECT el.entry_id, el.manifest_id, m.path, el.version, el.affected
		 FROM entry_locations el JOIN manifests m ON m.id = el.manifest_id
		 ORDER BY el.entry_id, m.path, el.version`)
	if err != nil {
		return nil, err
	}
	defer lrows.Close()
	for lrows.Next() {
		var id int64
		var l Location
		var aff int
		if err := lrows.Scan(&id, &l.ManifestID, &l.ManifestPath, &l.Version, &aff); err != nil {
			return nil, err
		}
		l.Affected = aff != 0
		if e := byID[id]; e != nil {
			e.Locations = append(e.Locations, l)
		}
	}
	return out, lrows.Err()
}
