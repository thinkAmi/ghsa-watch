// Package advisory は脆弱性データ（OSV、第2段階以降はリポジトリ advisory）を取り込む。
package advisory

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/store"
)

// OSVBaseURL は OSV のエクスポート（GCS）の URL。
var OSVBaseURL = "https://" + httpc.HostOSV

// OSVResult は 1 エコシステム分の取り込み結果。
type OSVResult struct {
	Ecosystem string
	// Downloaded は all.zip を取得し直したか（false なら 304 か、手元のものを使った）。
	Downloaded bool
	// Offline は取得に失敗し、手元の all.zip を使ったか。
	Offline bool
	// Scanned は zip を読んだか（新しいパッケージがなく、zip も変わっていなければ読まない）。
	Scanned bool
	// Packages は照合の対象にしたパッケージ数。
	Packages int
	// Advisories は取り込んだ advisory の数。
	Advisories int
	// Warning は処理は続けたが知らせたいこと。
	Warning string
}

// OSVImporter は OSV の all.zip を取得して、使っているパッケージの advisory だけを DB に取り込む。
type OSVImporter struct {
	Client   *httpc.Client
	Store    *store.Store
	CacheDir string
	// Offline なら取得せず、手元の all.zip だけを使う。
	Offline bool
}

func (im *OSVImporter) zipPath(eco string) string {
	return filepath.Join(im.CacheDir, eco, "all.zip")
}

// Import は ecosystem の all.zip を取得して取り込む。full なら ETag を無視して取り直し、すべて取り込み直す。
func (im *OSVImporter) Import(ctx context.Context, eco string, full bool) (OSVResult, error) {
	res := OSVResult{Ecosystem: eco}
	pkgs, err := im.Store.PackagesInUse(ctx, eco)
	if err != nil {
		return res, err
	}
	if len(pkgs) == 0 {
		return res, nil
	}

	zipPath := im.zipPath(eco)
	_, statErr := os.Stat(zipPath)
	haveLocal := statErr == nil
	url := fmt.Sprintf("%s/%s/all.zip", strings.TrimRight(OSVBaseURL, "/"), eco)

	changed := false
	if !im.Offline {
		changed, err = im.download(ctx, url, zipPath, haveLocal && !full)
		if err != nil {
			if !haveLocal {
				return res, fmt.Errorf("OSV の %s を取得できません: %w", eco, err)
			}
			res.Offline = true
			res.Warning = fmt.Sprintf("OSV の %s を取得できないため、手元のデータを使います: %v", eco, err)
		}
	} else if !haveLocal {
		return res, fmt.Errorf("OSV の %s の手元のデータがありません", eco)
	}
	res.Downloaded = changed

	etag, lastModified, err := im.Store.GetHTTPCache(ctx, url)
	if err != nil {
		return res, err
	}
	version := etag
	if version == "" {
		version = lastModified
	}
	if version == "" {
		// ETag も Last-Modified もない場合は、ファイルの更新時刻で代用する。
		if st, err := os.Stat(zipPath); err == nil {
			version = st.ModTime().UTC().String()
		}
	}

	// zip が変わった（または --full）なら全パッケージを、変わっていなければ新しく出てきたパッケージだけを読む。
	var targets []store.Package
	for _, p := range pkgs {
		if changed || full || p.OSVSyncedETag != version {
			targets = append(targets, p)
		}
	}
	res.Packages = len(targets)
	if len(targets) == 0 {
		return res, nil
	}

	n, err := im.scan(ctx, zipPath, eco, targets, version)
	if err != nil {
		return res, err
	}
	res.Scanned = true
	res.Advisories = n
	return res, nil
}

// download は all.zip を条件付きで取得する。取得し直したら true。
func (im *OSVImporter) download(ctx context.Context, url, dst string, conditional bool) (bool, error) {
	r, err := im.Client.GetConditional(ctx, url, conditional)
	if err != nil {
		return false, err
	}
	if r.NotModified {
		return false, nil
	}
	defer r.Body.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), "all.zip.*.tmp")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, r.Body); err != nil {
		tmp.Close()
		return false, fmt.Errorf("ダウンロードが途中で失敗しました: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	// 壊れた zip でキャッシュを上書きしないよう、開けることを確かめる。
	zr, err := zip.OpenReader(tmp.Name())
	if err != nil {
		return false, fmt.Errorf("取得した zip を開けません: %w", err)
	}
	zr.Close()
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return false, err
	}
	if err := im.Client.Commit(ctx, url, r); err != nil {
		return false, err
	}
	return true, nil
}

// minimal は zip 内の JSON を絞り込むために、パッケージ名だけを読む。
type minimal struct {
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
	} `json:"affected"`
}

func (im *OSVImporter) scan(ctx context.Context, zipPath, eco string, targets []store.Package, version string) (int, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, fmt.Errorf("%s を開けません: %w", zipPath, err)
	}
	defer zr.Close()

	byName := map[string]int64{}
	ids := make([]int64, 0, len(targets))
	for _, p := range targets {
		byName[p.Name] = p.ID
		ids = append(ids, p.ID)
	}

	var advs []store.Advisory
	for _, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		b, err := readZipFile(f)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", f.Name, err)
		}
		var m minimal
		if err := json.Unmarshal(b, &m); err != nil {
			continue
		}
		hit := false
		for _, a := range m.Affected {
			if a.Package.Ecosystem == eco {
				if _, ok := byName[a.Package.Name]; ok {
					hit = true
					break
				}
			}
		}
		if !hit {
			continue
		}
		adv, err := ParseOSV(b, eco, byName)
		if err != nil {
			continue
		}
		advs = append(advs, adv)
	}

	if err := im.Store.SaveOSVAdvisories(ctx, advs, ids, version); err != nil {
		return 0, err
	}
	return len(advs), nil
}

func readZipFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

var unmarshalOpts = protojson.UnmarshalOptions{DiscardUnknown: true}

// UnmarshalOSV は OSV の JSON を読む。
func UnmarshalOSV(b []byte) (*osvpb.Vulnerability, error) {
	v := &osvpb.Vulnerability{}
	if err := unmarshalOpts.Unmarshal(b, v); err != nil {
		return nil, err
	}
	if v.GetId() == "" {
		return nil, errors.New("id がありません")
	}
	return v, nil
}

// ParseOSV は OSV の JSON から、DB に保存する advisory を作る。byName は対象パッケージ名 → package_id。
func ParseOSV(b []byte, eco string, byName map[string]int64) (store.Advisory, error) {
	v, err := UnmarshalOSV(b)
	if err != nil {
		return store.Advisory{}, err
	}
	adv := store.Advisory{
		VulnID:     v.GetId(),
		Source:     "osv",
		InGlobalDB: true,
		Severity:   Severity(v),
		Summary:    v.GetSummary(),
		Details:    v.GetDetails(),
		Aliases:    strings.Join(v.GetAliases(), ","),
		RawJSON:    string(b),
	}
	if t := v.GetPublished(); t != nil {
		adv.PublishedAt = store.FormatTime(t.AsTime())
	}
	if t := v.GetModified(); t != nil {
		adv.ModifiedAt = store.FormatTime(t.AsTime())
	}
	if t := v.GetWithdrawn(); t != nil {
		adv.WithdrawnAt = store.FormatTime(t.AsTime())
	}

	perPkg := map[int64]*store.AdvisoryPackage{}
	for _, a := range v.GetAffected() {
		p := a.GetPackage()
		if p.GetEcosystem() != eco {
			continue
		}
		id, ok := byName[p.GetName()]
		if !ok {
			continue
		}
		ap := perPkg[id]
		if ap == nil {
			ap = &store.AdvisoryPackage{PackageID: id}
			perPkg[id] = ap
		}
		rng, fixed := describeRanges(a)
		ap.VulnerableRange = joinNonEmpty(" || ", ap.VulnerableRange, rng)
		ap.PatchedVersions = joinNonEmpty(", ", ap.PatchedVersions, fixed)
	}
	for _, ap := range perPkg {
		adv.Packages = append(adv.Packages, *ap)
	}
	return adv, nil
}

// Severity は advisory の深刻度を返す（critical / high / moderate / low / unknown）。
// GitHub 由来の OSV レコードは database_specific.severity に入っている。
func Severity(v *osvpb.Vulnerability) string {
	if ds := v.GetDatabaseSpecific(); ds != nil {
		if f, ok := ds.GetFields()["severity"]; ok {
			s := strings.ToLower(f.GetStringValue())
			switch s {
			case "critical", "high", "moderate", "low":
				return s
			case "medium":
				return "moderate"
			}
		}
	}
	return "unknown"
}

// SeverityRank は深刻度の順位を返す。大きいほど深刻。
func SeverityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "moderate":
		return 2
	case "low":
		return 1
	}
	return 0
}

// describeRanges は影響範囲を ">= 1.0.0, < 1.2.3 || >= 2.0.0, < 2.0.5" の形の文字列にする。
func describeRanges(a *osvpb.Affected) (rng, fixed string) {
	var parts, fixes []string
	for _, r := range a.GetRanges() {
		if r.GetType() != osvpb.Range_ECOSYSTEM && r.GetType() != osvpb.Range_SEMVER {
			continue
		}
		var cur []string
		flush := func() {
			if len(cur) > 0 {
				parts = append(parts, strings.Join(cur, ", "))
				cur = nil
			}
		}
		for _, e := range r.GetEvents() {
			switch {
			case e.GetIntroduced() != "":
				flush()
				if e.GetIntroduced() != "0" {
					cur = append(cur, ">= "+e.GetIntroduced())
				} else {
					cur = append(cur, ">= 0")
				}
			case e.GetFixed() != "":
				cur = append(cur, "< "+e.GetFixed())
				fixes = append(fixes, e.GetFixed())
				flush()
			case e.GetLastAffected() != "":
				cur = append(cur, "<= "+e.GetLastAffected())
				flush()
			case e.GetLimit() != "":
				cur = append(cur, "< "+e.GetLimit())
				flush()
			}
		}
		flush()
	}
	if len(parts) == 0 && len(a.GetVersions()) > 0 {
		vs := a.GetVersions()
		if len(vs) > 5 {
			parts = append(parts, fmt.Sprintf("= %s ほか %d 件", strings.Join(vs[:5], ", "), len(vs)-5))
		} else {
			parts = append(parts, "= "+strings.Join(vs, ", "))
		}
	}
	return strings.Join(parts, " || "), strings.Join(fixes, ", ")
}

func joinNonEmpty(sep string, a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + sep + b
}
