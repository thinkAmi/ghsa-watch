package advisory

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/ratelimit"
	"github.com/thinkAmi/ghsa-watch/internal/store"
)

// RepoAdvisory はリポジトリ advisory（GET /repos/{owner}/{repo}/security-advisories の 1 件）のうち、使う項目だけ。
// fetch_queue.body と advisories.raw_json にはこの形で保存する。
type RepoAdvisory struct {
	GHSAID      string  `json:"ghsa_id"`
	CVEID       *string `json:"cve_id"`
	HTMLURL     string  `json:"html_url"`
	Summary     string  `json:"summary"`
	Description string  `json:"description"`
	Severity    string  `json:"severity"`
	Identifiers []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifiers"`
	State           string                      `json:"state"`
	PublishedAt     *string                     `json:"published_at"`
	UpdatedAt       *string                     `json:"updated_at"`
	WithdrawnAt     *string                     `json:"withdrawn_at"`
	Vulnerabilities []RepoAdvisoryVulnerability `json:"vulnerabilities"`
	// Repository は取得元のリポジトリ（owner/repo）。API の応答にはなく、保存するときに足す。
	Repository string `json:"repository,omitempty"`
}

// RepoAdvisoryVulnerability は advisory が影響するパッケージ 1 つ。
type RepoAdvisoryVulnerability struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	VulnerableVersionRange *string `json:"vulnerable_version_range"`
	PatchedVersions        *string `json:"patched_versions"`
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// GitHub の advisory のエコシステム名 → OSV のエコシステム名。
var githubEcosystems = map[string]string{
	"rubygems": "RubyGems",
	"npm":      "npm",
}

// GitHubBaseURL は GitHub API の URL。
var GitHubBaseURL = "https://" + httpc.HostGitHubAPI

// FetchResult はリポジトリ advisory の取得結果。
type FetchResult struct {
	// Queue は依存先リポジトリの数。
	Queue int
	// Targets は今回処理しようとした数（未処理のもの）。
	Targets int
	// NewRound は全件を巡回し直し始めたか。
	NewRound bool
	// Fetched は 200 で取得した数、NotModified は 304 の数。
	Fetched     int
	NotModified int
	// Failed は取得できなかった数（見つからない、通信の失敗など）。
	Failed int
	// Pending は処理しきれずに次回へ回した数。
	Pending int
	// Limited は回数制限で打ち切った理由。
	Limited *ratelimit.LimitError
	// Errors は取得できなかったリポジトリと理由（多すぎる場合は先頭だけ）。
	Errors []string
}

// RepoAdvisoryFetcher は依存先リポジトリの advisory を取得する（設計 §7 の 4）。
type RepoAdvisoryFetcher struct {
	Client *httpc.Client
	Store  *store.Store
	// BaseURL はテスト用。空なら GitHubBaseURL。
	BaseURL string
	// Workers は並列数（既定 4）。GitHub の 2 次制限を避けるため少なくする（受けたら ratelimit が止める）。
	Workers int
	// Full なら ETag を使わずに取り直す。
	Full bool
	Log  func(format string, args ...any)
}

func (f *RepoAdvisoryFetcher) logf(format string, args ...any) {
	if f.Log != nil {
		f.Log(format, args...)
	}
}

// Fetch は未処理の依存先リポジトリについて、advisory を取得して fetch_queue に保存する。
// 回数制限に達したら打ち切り、残りは次回に回す。
func (f *RepoAdvisoryFetcher) Fetch(ctx context.Context) (FetchResult, error) {
	var res FetchResult
	newRound, err := f.Store.SyncFetchQueue(ctx)
	if err != nil {
		return res, err
	}
	res.NewRound = newRound
	items, err := f.Store.PendingFetches(ctx)
	if err != nil {
		return res, err
	}
	res.Targets = len(items)

	workers := f.Workers
	if workers <= 0 {
		workers = 4
	}
	ch := make(chan store.FetchItem)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var stop bool
	var fatal error
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range ch {
				mu.Lock()
				stopped := stop
				mu.Unlock()
				if stopped {
					continue
				}
				status, err := f.fetchOne(ctx, it)
				mu.Lock()
				switch {
				case err == nil && status == http.StatusNotModified:
					res.NotModified++
				case err == nil:
					res.Fetched++
				default:
					var le *ratelimit.LimitError
					if errors.As(err, &le) {
						stop = true
						if res.Limited == nil {
							res.Limited = le
						}
					} else if errors.Is(err, context.Canceled) || errors.Is(err, errStore) {
						stop = true
						if fatal == nil {
							fatal = err
						}
					} else {
						res.Failed++
						if len(res.Errors) < 20 {
							res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", it.Repo, err))
						}
					}
				}
				done := res.Fetched + res.NotModified + res.Failed
				mu.Unlock()
				if done%100 == 0 {
					f.logf("依存先リポジトリの advisory: %d / %d 件", done, len(items))
				}
			}
		}()
	}
	for _, it := range items {
		mu.Lock()
		stopped := stop
		mu.Unlock()
		if stopped || ctx.Err() != nil {
			break
		}
		ch <- it
	}
	close(ch)
	wg.Wait()
	if fatal != nil {
		return res, fatal
	}
	stats, err := f.Store.FetchQueueStats(ctx)
	if err != nil {
		return res, err
	}
	res.Queue, res.Pending = stats.Total, stats.Pending
	return res, ctx.Err()
}

var errStore = errors.New("DB に保存できません")

func (f *RepoAdvisoryFetcher) base() string {
	if f.BaseURL != "" {
		return strings.TrimRight(f.BaseURL, "/")
	}
	return GitHubBaseURL
}

// AdvisoriesURL は依存先リポジトリの advisory 一覧の URL を返す。
func AdvisoriesURL(base, repo string) string {
	return strings.TrimRight(base, "/") + "/repos/" + repo + "/security-advisories?state=published&per_page=100"
}

var repoNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*/[a-z0-9._-]+$`)

// fetchOne は 1 つの依存先リポジトリの advisory を取得する。返すのは HTTP のステータス。
func (f *RepoAdvisoryFetcher) fetchOne(ctx context.Context, it store.FetchItem) (int, error) {
	if !repoNameRe.MatchString(it.Repo) {
		err := fmt.Errorf("リポジトリ名として正しくありません")
		if e := f.Store.FinishFetch(ctx, it.Repo, 0, true, "", err.Error()); e != nil {
			return 0, fmt.Errorf("%w: %v", errStore, e)
		}
		return 0, err
	}
	u := AdvisoriesURL(f.base(), it.Repo)
	if it.URL != "" && !f.Full {
		// 名前が変わったリポジトリは、前回のリダイレクト先に直接問い合わせる（301 も回数を消費するため）。
		u = it.URL
	}
	accept := http.Header{"Accept": {"application/vnd.github+json"}}
	r, err := f.Client.GetConditionalWithHeader(ctx, u, it.HaveBody && !f.Full, accept)
	if err != nil {
		if it.URL != "" {
			// リダイレクト先が使えなくなった場合に備えて、次回は元の URL から問い合わせ直す。
			_ = f.Store.SetFetchURL(ctx, it.Repo, "")
		}
		var se *httpc.StatusError
		if errors.As(err, &se) && (se.StatusCode == 404 || se.StatusCode == 403 || se.StatusCode == 410 || se.StatusCode == 451 || se.StatusCode == 422) {
			// リポジトリが消えた、private になった、advisory を読めないなど。前回の内容も消す。
			if e := f.Store.FinishFetch(ctx, it.Repo, se.StatusCode, true, "", se.Status); e != nil {
				return 0, fmt.Errorf("%w: %v", errStore, e)
			}
			return se.StatusCode, err
		}
		f.failed(ctx, it.Repo, err)
		return 0, err
	}
	redirected := r.FinalURL != "" && r.FinalURL != u
	if redirected {
		if err := f.rememberRedirect(ctx, it.Repo, u, r); err != nil {
			return 0, fmt.Errorf("%w: %v", errStore, err)
		}
	}
	if r.NotModified {
		if err := f.Store.FinishFetch(ctx, it.Repo, http.StatusNotModified, false, "", ""); err != nil {
			return 0, fmt.Errorf("%w: %v", errStore, err)
		}
		return http.StatusNotModified, nil
	}

	advs, err := decodeAdvisories(r.Body)
	r.Body.Close()
	if err != nil {
		f.failed(ctx, it.Repo, err)
		return 0, err
	}
	// 2 ページ目以降（advisory が 100 件を超えるリポジトリ）。ETag は 1 ページ目で判定する。
	next := nextLink(r.Header)
	for page := 2; next != "" && page <= 20; page++ {
		body, h, err := f.Client.Get(ctx, next, accept)
		if err != nil {
			f.failed(ctx, it.Repo, err)
			return 0, err
		}
		more, err := decodeAdvisories(strings.NewReader(string(body)))
		if err != nil {
			f.failed(ctx, it.Repo, err)
			return 0, err
		}
		advs = append(advs, more...)
		next = nextLink(h)
	}
	for i := range advs {
		advs[i].Repository = it.Repo
	}
	b, err := json.Marshal(advs)
	if err != nil {
		return 0, err
	}
	if err := f.Store.FinishFetch(ctx, it.Repo, http.StatusOK, true, string(b), ""); err != nil {
		return 0, fmt.Errorf("%w: %v", errStore, err)
	}
	commitURL := u
	if redirected {
		commitURL = r.FinalURL
	}
	if err := f.Client.Commit(ctx, commitURL, r); err != nil {
		return 0, fmt.Errorf("%w: %v", errStore, err)
	}
	return http.StatusOK, nil
}

// rememberRedirect はリダイレクト先の URL を覚え、304 のときは ETag もリダイレクト先に移す。
func (f *RepoAdvisoryFetcher) rememberRedirect(ctx context.Context, repo, from string, r *httpc.ConditionalResult) error {
	if r.NotModified {
		etag, lm, err := f.Store.GetHTTPCache(ctx, from)
		if err != nil {
			return err
		}
		if err := f.Store.PutHTTPCache(ctx, r.FinalURL, etag, lm); err != nil {
			return err
		}
	}
	return f.Store.SetFetchURL(ctx, repo, r.FinalURL)
}

// failed は一時的な失敗を記録する。回数制限と中断のときは記録せず、未処理のまま残す。
func (f *RepoAdvisoryFetcher) failed(ctx context.Context, repo string, err error) {
	if errors.Is(err, ratelimit.ErrLimited) || ctx.Err() != nil {
		return
	}
	_ = f.Store.FetchFailed(ctx, repo, err.Error())
}

func decodeAdvisories(r io.Reader) ([]RepoAdvisory, error) {
	var advs []RepoAdvisory
	if err := json.NewDecoder(r).Decode(&advs); err != nil {
		return nil, fmt.Errorf("advisory の一覧を読めません: %w", err)
	}
	return advs, nil
}

var linkNext = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

func nextLink(h http.Header) string {
	if h == nil {
		return ""
	}
	if m := linkNext.FindStringSubmatch(h.Get("Link")); m != nil {
		return m[1]
	}
	return ""
}

// GlobalIndex はグローバル DB にある GHSA ID の一覧。
// OSV の all.zip のファイル名と、GitHub のグローバル DB に問い合わせて掲載済みと確かめたもの。
type GlobalIndex struct {
	ids map[string]bool
	// checked は GET /advisories/{ghsa_id} で掲載済みと確かめたもの（別のエコシステムにだけ載っているものなど）。
	checked map[string]bool
	// Missing は手元に all.zip がないエコシステム。
	Missing []string
}

// LoadGlobalIndex は手元の all.zip の中のファイル名（<ID>.json）から GHSA ID の一覧を作る。
// zip の中身は読まず、ファイルの一覧だけを読む。
func LoadGlobalIndex(cacheDir string, ecosystems []string) (GlobalIndex, error) {
	idx := GlobalIndex{ids: map[string]bool{}}
	for _, eco := range ecosystems {
		p := filepath.Join(cacheDir, eco, "all.zip")
		zr, err := zip.OpenReader(p)
		if errors.Is(err, os.ErrNotExist) {
			idx.Missing = append(idx.Missing, eco)
			continue
		}
		if err != nil {
			return idx, fmt.Errorf("%s を開けません: %w", p, err)
		}
		for _, f := range zr.File {
			name := strings.TrimSuffix(filepath.Base(f.Name), ".json")
			if strings.HasPrefix(name, "GHSA-") {
				idx.ids[name] = true
			}
		}
		zr.Close()
	}
	return idx, nil
}

// Has は GHSA ID がグローバル DB にあるかを返す。
func (g GlobalIndex) Has(id string) bool { return g.ids[id] || g.checked[id] }

// RebuildResult はリポジトリ advisory の作り直しの結果。
type RebuildResult struct {
	// Advisories は自分の依存に関係するリポジトリ advisory の数（グローバル DB にあるものも含む）。
	Advisories int
	// RepoOnly はそのうちグローバル DB にないもの。
	RepoOnly int
	// Warning は処理は続けたが知らせたいこと。
	Warning string
}

// RebuildRepoAdvisories は、取得済みのリポジトリ advisory（fetch_queue.body）から、
// 自分の依存に関係するものを advisories に入れ直す。通信はしない。
//   - vulnerabilities[].package のエコシステムとパッケージ名で絞る（設計 §18.2）
//   - GHSA ID が OSV の all.zip にあるか、GitHub のグローバル DB で掲載済みと確かめていれば in_global_db、
//     なければ repo_only（設計 §8.2）
//   - OSV から取り込み済みの advisory は OSV の内容を使う
func RebuildRepoAdvisories(ctx context.Context, st *store.Store, cacheDir string) (RebuildResult, error) {
	var res RebuildResult
	bodies, err := st.FetchBodies(ctx)
	if err != nil {
		return res, err
	}
	pkgs, err := st.PackageIDsByName(ctx)
	if err != nil {
		return res, err
	}
	var ecos []string
	for _, eco := range []string{"RubyGems", "npm"} {
		if len(pkgs[eco]) > 0 {
			ecos = append(ecos, eco)
		}
	}
	idx, err := LoadGlobalIndex(cacheDir, ecos)
	if err != nil {
		return res, err
	}
	if idx.checked, err = st.GlobalChecked(ctx); err != nil {
		return res, err
	}
	if len(idx.Missing) > 0 && len(bodies) > 0 {
		res.Warning = fmt.Sprintf("OSV の all.zip が手元にないため（%s）、グローバル DB に入っているかを判定できません", strings.Join(idx.Missing, ", "))
	}

	repos := make([]string, 0, len(bodies))
	for r := range bodies {
		repos = append(repos, r)
	}
	sort.Strings(repos)
	var advs []store.Advisory
	for _, repo := range repos {
		var list []RepoAdvisory
		if err := json.Unmarshal([]byte(bodies[repo]), &list); err != nil {
			continue
		}
		for _, ra := range list {
			if a, ok := toAdvisory(ra, pkgs, idx); ok {
				advs = append(advs, a)
			}
		}
	}
	if _, err := st.ReplaceRepoAdvisories(ctx, advs); err != nil {
		return res, err
	}
	res.Advisories = len(advs)
	for _, a := range advs {
		if !a.InGlobalDB {
			res.RepoOnly++
		}
	}
	return res, nil
}

func toAdvisory(ra RepoAdvisory, pkgs map[string]map[string]int64, idx GlobalIndex) (store.Advisory, bool) {
	if !strings.HasPrefix(ra.GHSAID, "GHSA-") || (ra.State != "" && ra.State != "published") {
		return store.Advisory{}, false
	}
	perPkg := map[int64]*store.AdvisoryPackage{}
	var order []int64
	for _, v := range ra.Vulnerabilities {
		eco, ok := githubEcosystems[strings.ToLower(v.Package.Ecosystem)]
		if !ok {
			continue
		}
		id, ok := pkgs[eco][v.Package.Name]
		if !ok {
			continue
		}
		ap := perPkg[id]
		if ap == nil {
			ap = &store.AdvisoryPackage{PackageID: id}
			perPkg[id] = ap
			order = append(order, id)
		}
		rng := strings.TrimSpace(str(v.VulnerableVersionRange))
		if rng == "" {
			// 範囲が書かれていなければ、すべてのバージョンが該当するとみなす。
			rng = ">= 0"
		}
		ap.VulnerableRange = joinNonEmpty(" || ", ap.VulnerableRange, rng)
		ap.PatchedVersions = joinNonEmpty(", ", ap.PatchedVersions, strings.TrimSpace(str(v.PatchedVersions)))
	}
	if len(order) == 0 {
		return store.Advisory{}, false
	}
	var aliases []string
	if c := str(ra.CVEID); c != "" {
		aliases = append(aliases, c)
	}
	for _, i := range ra.Identifiers {
		if i.Value != ra.GHSAID && i.Value != str(ra.CVEID) && i.Value != "" {
			aliases = append(aliases, i.Value)
		}
	}
	raw, _ := json.Marshal(ra)
	a := store.Advisory{
		VulnID:       ra.GHSAID,
		Source:       "repo_advisory",
		InGlobalDB:   idx.Has(ra.GHSAID),
		Severity:     repoSeverity(ra.Severity),
		Summary:      ra.Summary,
		Details:      ra.Description,
		Aliases:      strings.Join(aliases, ","),
		PublishedAt:  normalizeTime(str(ra.PublishedAt)),
		ModifiedAt:   normalizeTime(str(ra.UpdatedAt)),
		WithdrawnAt:  normalizeTime(str(ra.WithdrawnAt)),
		RawJSON:      string(raw),
		RepoFullName: ra.Repository,
		URL:          ra.HTMLURL,
	}
	for _, id := range order {
		a.Packages = append(a.Packages, *perPkg[id])
	}
	return a, true
}

func repoSeverity(s string) string {
	switch strings.ToLower(s) {
	case "critical", "high", "low":
		return strings.ToLower(s)
	case "medium", "moderate":
		return "moderate"
	}
	return "unknown"
}

func normalizeTime(s string) string {
	if s == "" {
		return ""
	}
	if t := store.ParseTime(s); !t.IsZero() {
		return store.FormatTime(t)
	}
	return s
}
