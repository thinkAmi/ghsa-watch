// Package resolve はパッケージから依存先リポジトリ（GitHub）を特定する（設計 §6、§7 の 3）。
//
// 問い合わせ先は npm registry、rubygems.org、deps.dev。送るのは公開レジストリのパッケージ名だけで、
// 自分が使っているバージョンは送らない（設計 §11）。問い合わせる関数は pubpkg.Name しか受け取らない。
//
//  1. レジストリ（npm は /{name}/latest、RubyGems は /api/v1/gems/{name}.json）のリンクから探す
//  2. レジストリにあるのに GitHub のリンクがない場合だけ、deps.dev で探す
//     （レジストリにない名前は、private パッケージの名前かもしれないので deps.dev には送らない）
package resolve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/pubpkg"
)

// Result は依存先リポジトリを調べた結果。
type Result struct {
	// Repo は "owner/repo"（小文字）。特定できなければ空。
	Repo string
	// Via は特定に使った問い合わせ先。
	Via string
	// Note は特定できなかった理由。
	Note string
}

// 特定できなかった理由。
const (
	NoteNotInRegistry = "レジストリにありません"
	NoteNoGitHub      = "GitHub のリポジトリが見つかりません"
)

// Resolver は依存先リポジトリを調べる。
type Resolver struct {
	Client *httpc.Client
	// テスト用。空なら本番の URL。
	NPMBase      string
	RubyGemsBase string
	DepsDevBase  string
}

func base(v, host string) string {
	if v != "" {
		return strings.TrimRight(v, "/")
	}
	return "https://" + host
}

// Resolve はパッケージの依存先リポジトリを調べる。
// エラーは一時的な失敗（通信の失敗、回数制限など）で、次回にやり直す。
func (r *Resolver) Resolve(ctx context.Context, n pubpkg.Name) (Result, error) {
	var links []string
	var via string
	var err error
	switch n.Ecosystem() {
	case pubpkg.NPM:
		via = httpc.HostNPMRegistry
		links, err = r.npmLinks(ctx, n)
	case pubpkg.RubyGems:
		via = httpc.HostRubyGems
		links, err = r.gemLinks(ctx, n)
	default:
		return Result{}, fmt.Errorf("対応していないエコシステムです: %s", n.Ecosystem())
	}
	if errors.Is(err, errNotFound) {
		return Result{Note: NoteNotInRegistry}, nil
	}
	if err != nil {
		return Result{}, err
	}
	for _, l := range links {
		if repo := GitHubRepo(l); repo != "" {
			return Result{Repo: repo, Via: via}, nil
		}
	}

	links, err = r.depsDevLinks(ctx, n)
	if errors.Is(err, errNotFound) {
		return Result{Note: NoteNoGitHub}, nil
	}
	if err != nil {
		return Result{}, err
	}
	for _, l := range links {
		if repo := GitHubRepo(l); repo != "" {
			return Result{Repo: repo, Via: httpc.HostDepsDev}, nil
		}
	}
	return Result{Note: NoteNoGitHub}, nil
}

var errNotFound = errors.New("not found")

func (r *Resolver) getJSON(ctx context.Context, u string, v any) error {
	body, _, err := r.Client.Get(ctx, u, http.Header{"Accept": {"application/json"}})
	if err != nil {
		if httpc.IsStatus(err, http.StatusNotFound) {
			return errNotFound
		}
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("%s: 応答を読めません: %w", u, err)
	}
	return nil
}

// stringOrURL は npm の "repository": "owner/repo" と {"url": "..."} の両方を読む。
type stringOrURL string

func (s *stringOrURL) UnmarshalJSON(b []byte) error {
	var str string
	if json.Unmarshal(b, &str) == nil {
		*s = stringOrURL(str)
		return nil
	}
	var obj struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(b, &obj) == nil {
		*s = stringOrURL(obj.URL)
	}
	return nil
}

var npmShorthand = regexp.MustCompile(`^(?:github:)?([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9._-]+)$`)

func (r *Resolver) npmLinks(ctx context.Context, n pubpkg.Name) ([]string, error) {
	u := base(r.NPMBase, httpc.HostNPMRegistry) + "/" + url.PathEscape(n.Name()) + "/latest"
	var m struct {
		Repository stringOrURL `json:"repository"`
		Homepage   stringOrURL `json:"homepage"`
		Bugs       stringOrURL `json:"bugs"`
	}
	if err := r.getJSON(ctx, u, &m); err != nil {
		return nil, err
	}
	repo := strings.TrimSpace(string(m.Repository))
	// "owner/repo" と "github:owner/repo" は GitHub の省略形。
	if sm := npmShorthand.FindStringSubmatch(repo); sm != nil {
		repo = "https://github.com/" + sm[1] + "/" + sm[2]
	}
	return []string{repo, string(m.Homepage), string(m.Bugs)}, nil
}

func (r *Resolver) gemLinks(ctx context.Context, n pubpkg.Name) ([]string, error) {
	u := base(r.RubyGemsBase, httpc.HostRubyGems) + "/api/v1/gems/" + url.PathEscape(n.Name()) + ".json"
	var m struct {
		SourceCodeURI string `json:"source_code_uri"`
		HomepageURI   string `json:"homepage_uri"`
		BugTrackerURI string `json:"bug_tracker_uri"`
		ChangelogURI  string `json:"changelog_uri"`
	}
	if err := r.getJSON(ctx, u, &m); err != nil {
		return nil, err
	}
	return []string{m.SourceCodeURI, m.HomepageURI, m.BugTrackerURI, m.ChangelogURI}, nil
}

func depsDevSystem(eco string) string {
	if eco == pubpkg.RubyGems {
		return "rubygems"
	}
	return "npm"
}

func depsDevEscape(s string) string {
	return strings.ReplaceAll(url.PathEscape(s), "@", "%40")
}

// depsDevLinks は deps.dev で、既定のバージョン（deps.dev が決めるもの。自分のバージョンではない）のリンクを探す。
func (r *Resolver) depsDevLinks(ctx context.Context, n pubpkg.Name) ([]string, error) {
	pkgURL := base(r.DepsDevBase, httpc.HostDepsDev) + "/v3/systems/" + depsDevSystem(n.Ecosystem()) + "/packages/" + depsDevEscape(n.Name())
	var pkg struct {
		Versions []struct {
			VersionKey struct {
				Version string `json:"version"`
			} `json:"versionKey"`
			IsDefault bool `json:"isDefault"`
		} `json:"versions"`
	}
	if err := r.getJSON(ctx, pkgURL, &pkg); err != nil {
		return nil, err
	}
	def := ""
	for _, v := range pkg.Versions {
		if v.IsDefault {
			def = v.VersionKey.Version
		}
	}
	if def == "" {
		return nil, nil
	}
	var ver struct {
		Links []struct {
			Label string `json:"label"`
			URL   string `json:"url"`
		} `json:"links"`
		RelatedProjects []struct {
			ProjectKey struct {
				ID string `json:"id"`
			} `json:"projectKey"`
			RelationType string `json:"relationType"`
		} `json:"relatedProjects"`
	}
	if err := r.getJSON(ctx, pkgURL+"/versions/"+depsDevEscape(def), &ver); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range ver.RelatedProjects {
		if p.RelationType == "SOURCE_REPO" {
			out = append(out, "https://"+p.ProjectKey.ID)
		}
	}
	for _, l := range ver.Links {
		if l.Label == "SOURCE_REPO" {
			out = append(out, l.URL)
		}
	}
	for _, l := range ver.Links {
		if l.Label != "SOURCE_REPO" {
			out = append(out, l.URL)
		}
	}
	return out, nil
}

var (
	githubURL = regexp.MustCompile(`(?i)(?:^|[/@.])github\.com[/:]([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9._-]+)`)
	// github.com/<予約語>/... はリポジトリではない。
	reservedOwners = map[string]bool{
		"sponsors": true, "orgs": true, "users": true, "apps": true, "marketplace": true,
		"topics": true, "features": true, "settings": true, "advisories": true,
	}
)

// GitHubRepo は URL から "owner/repo"（小文字）を取り出す。GitHub のリポジトリでなければ空文字。
func GitHubRepo(link string) string {
	m := githubURL.FindStringSubmatch(strings.TrimSpace(link))
	if m == nil {
		return ""
	}
	owner, repo := strings.ToLower(m[1]), strings.ToLower(strings.TrimSuffix(m[2], ".git"))
	if reservedOwners[owner] || repo == "" || repo == "." || repo == ".." {
		return ""
	}
	return owner + "/" + repo
}
