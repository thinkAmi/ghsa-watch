package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/config"
	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/osvtest"
	"github.com/thinkAmi/ghsa-watch/internal/ratelimit"
	"github.com/thinkAmi/ghsa-watch/internal/store"
)

// gemLockVuln には、第三者に名前を送ってはいけない gem（GIT 由来、privacy.exclude_packages に一致）も入れる。
const gemLockVuln = `GIT
  remote: https://github.com/acme/hidden-gitgem.git
  revision: 0123456789abcdef
  specs:
    hidden-gitgem (0.1.0)

GEM
  remote: https://rubygems.org/
  specs:
    corp-internal-gem (1.0.0)
    rack (3.0.9)

PLATFORMS
  ruby

DEPENDENCIES
  corp-internal-gem
  hidden-gitgem!
  rack
`

// pnpmLock の @privorg/internal-ui は .npmrc で社内レジストリから取得する設定にする。
const pnpmLock = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      '@privorg/internal-ui':
        specifier: ^1.0.0
        version: 1.0.0
      lodash:
        specifier: ^4.17.0
        version: 4.17.20

packages:

  '@privorg/internal-ui@1.0.0':
    resolution: {integrity: sha512-z}

  lodash@4.17.20:
    resolution: {integrity: sha512-x}

snapshots:

  '@privorg/internal-ui@1.0.0': {}

  lodash@4.17.20: {}
`

const gemLockFixed = `GEM
  remote: https://rubygems.org/
  specs:
    rack (3.1.9)

PLATFORMS
  ruby

DEPENDENCIES
  rack
`

const yarnLock = `# yarn lockfile v1


lodash@^4.17.0:
  version "4.17.20"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#abc"
`

// fakeNet は GitHub API、OSV、レジストリ、deps.dev の偽物。すべてのリクエストを記録する。
type fakeNet struct {
	mu       sync.Mutex
	requests []string // リクエストの全文（URL、ヘッダー、ボディ）
	hosts    []string
	paths    []string
	gemLock  string
	headSHA  string
	zips     map[string][]byte
	// advisories は依存先リポジトリ（owner/repo）→ security-advisories の応答。
	advisories map[string]string
	// remaining は GitHub API の残り回数。
	remaining int
	resetAt   time.Time
	// gemRepos は gem 名 → source_code_uri（rack 以外）。
	gemRepos map[string]string
	// renamed は名前が変わった依存先リポジトリ → リポジトリ ID（/repositories/{id}/... にリダイレクトする）。
	renamed map[string]string
	// global は GitHub のグローバル DB（GET /advisories/{id}）にある GHSA → type。なければ 404。
	global map[string]string
}

func (f *fakeNet) RoundTrip(r *http.Request) (*http.Response, error) {
	dump, _ := httputil.DumpRequestOut(r, true)
	f.mu.Lock()
	f.requests = append(f.requests, string(dump))
	f.hosts = append(f.hosts, r.URL.Host)
	f.paths = append(f.paths, r.URL.Path)
	gemLock, head := f.gemLock, f.headSHA
	advs := map[string]string{}
	for k, v := range f.advisories {
		advs[k] = v
	}
	if f.remaining == 0 && f.resetAt.IsZero() {
		f.remaining = 4990
	}
	if f.resetAt.IsZero() {
		f.resetAt = time.Now().Add(time.Hour)
	}
	remaining, reset := f.remaining, f.resetAt
	f.mu.Unlock()

	reply := func(code int, body []byte, h http.Header) (*http.Response, error) {
		if h == nil {
			h = http.Header{}
		}
		return &http.Response{StatusCode: code, Status: fmt.Sprint(code), Header: h, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
	}
	jsonReply := func(v any) (*http.Response, error) {
		b, _ := json.Marshal(v)
		return reply(200, b, nil)
	}

	switch r.URL.Host {
	case httpc.HostGitHubAPI:
		if r.Header.Get("Authorization") != "Bearer test-token" {
			return reply(401, nil, nil)
		}
		if r.URL.Path == "/rate_limit" {
			return jsonReply(map[string]any{"resources": map[string]any{"core": map[string]any{
				"limit": 5000, "remaining": remaining, "reset": reset.Unix()}}})
		}
		if id, ok := strings.CutPrefix(r.URL.Path, "/advisories/"); ok {
			if typ, ok := f.global[id]; ok {
				return jsonReply(map[string]string{"ghsa_id": id, "type": typ})
			}
			return reply(404, []byte(`{"message":"Not Found"}`), nil)
		}
		advPath := r.URL.Path
		if rest, ok := strings.CutPrefix(advPath, "/repositories/"); ok {
			id := strings.TrimSuffix(rest, "/security-advisories")
			for name, rid := range f.renamed {
				if rid == id {
					advPath = "/repos/" + name + "/security-advisories"
				}
			}
		} else if repo, ok := strings.CutSuffix(strings.TrimPrefix(advPath, "/repos/"), "/security-advisories"); ok && f.renamed[repo] != "" {
			return reply(301, nil, http.Header{"Location": {"https://api.github.com/repositories/" + f.renamed[repo] + "/security-advisories?" + r.URL.RawQuery}})
		}
		if repo, ok := strings.CutSuffix(strings.TrimPrefix(advPath, "/repos/"), "/security-advisories"); ok {
			body, ok := advs[repo]
			if !ok {
				return reply(404, []byte(`{"message":"Not Found"}`), nil)
			}
			etag := fmt.Sprintf(`W/"%x"`, len(body)*31+len(repo))
			h := http.Header{"Etag": {etag}, "X-Ratelimit-Limit": {"5000"}, "X-Ratelimit-Reset": {fmt.Sprint(reset.Unix())}}
			if r.Header.Get("If-None-Match") == etag {
				h.Set("X-Ratelimit-Remaining", fmt.Sprint(remaining))
				return reply(304, nil, h)
			}
			f.mu.Lock()
			f.remaining--
			h.Set("X-Ratelimit-Remaining", fmt.Sprint(f.remaining))
			f.mu.Unlock()
			return reply(200, []byte(body), h)
		}
		switch r.URL.Path {
		case "/repos/acme/secret-app":
			return jsonReply(map[string]string{"default_branch": "main"})
		case "/repos/acme/secret-app/commits/main":
			return reply(200, []byte(head), nil)
		case "/repos/acme/secret-app/git/trees/" + head:
			return jsonReply(map[string]any{"truncated": false, "tree": []map[string]string{
				{"path": "backend", "type": "tree", "sha": "t1"},
				{"path": "backend/Gemfile.lock", "type": "blob", "sha": "blob-" + head},
				{"path": "frontend/node_modules/x/yarn.lock", "type": "blob", "sha": "ignored"},
				{"path": "README.md", "type": "blob", "sha": "r1"},
			}})
		case "/repos/acme/secret-app/git/blobs/blob-" + head:
			return reply(200, []byte(gemLock), nil)
		}
	case httpc.HostOSV:
		eco := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/all.zip")
		z, ok := f.zips[eco]
		if !ok {
			return reply(404, nil, nil)
		}
		etag := fmt.Sprintf(`"%s-%d"`, eco, len(z))
		if r.Header.Get("If-None-Match") == etag {
			return reply(304, nil, nil)
		}
		return reply(200, z, http.Header{"Etag": {etag}})
	case httpc.HostRubyGems:
		if name, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/gems/"), ".json"); ok && f.gemRepos[name] != "" {
			return jsonReply(map[string]string{"source_code_uri": f.gemRepos[name]})
		}
		if r.URL.Path == "/api/v1/gems/rack.json" {
			return jsonReply(map[string]string{"source_code_uri": "https://github.com/rack/rack", "homepage_uri": "https://rack.github.io/"})
		}
		return reply(404, []byte("This rubygem could not be found."), nil)
	case httpc.HostNPMRegistry:
		if r.URL.Path == "/lodash/latest" {
			return jsonReply(map[string]any{"repository": map[string]string{"type": "git", "url": "git+https://github.com/lodash/lodash.git"}})
		}
		return reply(404, []byte(`{"error":"Not found"}`), nil)
	case httpc.HostDepsDev:
		return reply(404, []byte(`{"error":"not found"}`), nil)
	}
	return reply(404, nil, nil)
}

// repoAdvisoriesJSON は security-advisories の応答を作る。
func repoAdvisoriesJSON(advs ...map[string]any) string {
	b, _ := json.Marshal(advs)
	return string(b)
}

func repoAdvisory(id, eco, pkg, rng, patched, severity string) map[string]any {
	return map[string]any{
		"ghsa_id": id, "cve_id": nil, "html_url": "https://github.com/x/y/security/advisories/" + id,
		"summary": "summary of " + id, "description": "details", "severity": severity, "state": "published",
		"identifiers":  []map[string]string{{"type": "GHSA", "value": id}},
		"published_at": "2026-11-20T23:22:48Z", "updated_at": "2026-12-02T21:38:44Z", "withdrawn_at": nil,
		"vulnerabilities": []map[string]any{{
			"package":                  map[string]string{"ecosystem": eco, "name": pkg},
			"vulnerable_version_range": rng, "patched_versions": patched,
		}},
		"publisher": map[string]any{"login": "someone"},
	}
}

func (f *fakeNet) countPath(suffix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, p := range f.paths {
		if strings.HasSuffix(p, suffix) {
			n++
		}
	}
	return n
}

func (f *fakeNet) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests, f.hosts, f.paths = nil, nil, nil
}

func gitInit(t *testing.T, dir string) {
	t.Helper()
	for _, args := range [][]string{{"init", "-q"}, {"config", "user.email", "t@example.com"}, {"config", "user.name", "t"}} {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
}

func TestSync_EndToEnd(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git がありません")
	}
	ctx := context.Background()
	t.Setenv("GH_TOKEN", "test-token")

	// path 方式のリポジトリ（作業ツリーを読む。コミット前のファイルも対象）
	local := filepath.Join(t.TempDir(), "private-local-app")
	os.MkdirAll(filepath.Join(local, "web"), 0o755)
	os.MkdirAll(filepath.Join(local, "ui"), 0o755)
	gitInit(t, local)
	os.WriteFile(filepath.Join(local, "web", "yarn.lock"), []byte(yarnLock), 0o644)
	os.WriteFile(filepath.Join(local, "ui", "pnpm-lock.yaml"), []byte(pnpmLock), 0o644)
	// .npmrc は .gitignore されていても読む
	os.WriteFile(filepath.Join(local, ".gitignore"), []byte(".npmrc\n"), 0o644)
	os.WriteFile(filepath.Join(local, ".npmrc"), []byte("@privorg:registry=https://npm.pkg.github.com\n//npm.pkg.github.com/:_authToken=${TOKEN}\n"), 0o644)
	os.MkdirAll(filepath.Join(local, "vendor", "bundle"), 0o755)
	os.WriteFile(filepath.Join(local, "vendor", "bundle", "Gemfile.lock"), []byte(gemLockVuln), 0o644)

	cfg := &config.Config{
		GitHub: config.GitHub{Reserve: 500, MaxRequestsPerSync: 2000},
		Folders: []config.Folder{{
			Name: "Secret Folder",
			Repos: []config.Repo{
				{GitHub: "acme/secret-app"},
				{Path: local, Name: "private-local-app"},
			},
		}},
		Privacy: config.Privacy{ExcludePackages: []string{"corp-*"}},
	}

	home := t.TempDir()
	paths := config.Paths{DB: filepath.Join(home, "db.sqlite"), Cache: filepath.Join(home, "cache")}
	st, err := store.Open(ctx, paths.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rubyZip := func(extra ...osvtest.Vuln) []byte {
		return osvtest.Zip(append([]osvtest.Vuln{
			{ID: "GHSA-rack-0000-0001", Ecosystem: "RubyGems", Package: "rack", Introduced: "3.0.0", Fixed: "3.1.9", Severity: "HIGH"},
			{ID: "GHSA-other-000-0002", Ecosystem: "RubyGems", Package: "unused-gem", Severity: "HIGH"},
		}, extra...)...)
	}
	net := &fakeNet{
		gemLock: gemLockVuln,
		headSHA: "sha1",
		zips: map[string][]byte{
			"RubyGems": rubyZip(),
			"npm": osvtest.Zip(
				osvtest.Vuln{ID: "GHSA-loda-0000-0003", Ecosystem: "npm", Package: "lodash", Fixed: "4.17.21", Severity: "CRITICAL"},
				osvtest.Vuln{ID: "MAL-2026-0004", Ecosystem: "npm", Package: "evil-pkg"},
			),
		},
		advisories: map[string]string{
			// グローバル DB にもあるもの（global）と、まだないもの（repo_only）、別のパッケージのもの
			"rack/rack": repoAdvisoriesJSON(
				repoAdvisory("GHSA-rack-0000-0001", "rubygems", "rack", ">= 3.0, < 3.1.9", "3.1.9", "high"),
				repoAdvisory("GHSA-rack-repo-0005", "rubygems", "rack", ">= 3.0, < 3.0.10", "3.0.10", "medium"),
				repoAdvisory("GHSA-rack-othr-0006", "rubygems", "rack-session", "< 9.9", "9.9", "low"),
				// グローバル DB では別のエコシステム（Maven）にだけ載っているもの → global
				repoAdvisory("GHSA-rack-mavn-0007", "rubygems", "rack", ">= 3.0, < 3.1.9", "3.1.9", "high"),
			),
			"lodash/lodash": "[]",
		},
		// lodash は名前が変わったリポジトリとして、301 でリダイレクトする
		renamed: map[string]string{"lodash/lodash": "42"},
		global:  map[string]string{"GHSA-rack-mavn-0007": "reviewed"},
	}
	var logBuf bytes.Buffer
	s := &Syncer{
		Config: cfg, Store: st, Paths: paths, Out: io.Discard, Log: &logBuf,
		NewClient: func(token string, l *ratelimit.Limiter) *httpc.Client {
			return httpc.New(httpc.WithGitHubToken(token), httpc.WithCache(st), httpc.WithTransport(net), httpc.WithLimiter(l))
		},
	}

	sum, err := s.Run(ctx, Options{})
	if err != nil {
		t.Fatalf("%v\n%s", err, logBuf.String())
	}
	if len(sum.Errors) > 0 {
		t.Fatalf("errors = %v\n%s", sum.Errors, logBuf.String())
	}
	// rack（OSV）、rack（repo_only）、rack（別のエコシステムで掲載済み）、lodash は web/yarn.lock と
	// ui/pnpm-lock.yaml の 2 か所で 1 エントリ
	if got := sum.Match.Count("created"); got != 4 {
		t.Fatalf("created = %d, changes = %+v", got, sum.Match.Changes)
	}
	entries, _ := st.ListEntries(ctx, store.EntryFilter{})
	got := map[string]string{}
	for _, e := range entries {
		got[e.VulnID] = e.RepoName + " " + e.PackageName + " " + e.Versions + " " + e.Kind
	}
	want := map[string]string{
		"GHSA-rack-0000-0001": "secret-app rack 3.0.9 global",
		"GHSA-rack-repo-0005": "secret-app rack 3.0.9 repo_only",
		"GHSA-rack-mavn-0007": "secret-app rack 3.0.9 global",
		"GHSA-loda-0000-0003": "private-local-app lodash 4.17.20 global",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("entries[%s] = %q, want %q（all = %v）", k, got[k], v, got)
		}
	}
	if sum.Rebuild.RepoOnly != 1 || sum.Rebuild.Advisories != 3 {
		t.Errorf("rebuild = %+v", sum.Rebuild)
	}
	// all.zip にない 2 件だけをグローバル DB に問い合わせる
	if sum.GlobalCheck.Checked != 2 || sum.GlobalCheck.Found != 1 || net.countPath("/advisories/GHSA-rack-0000-0001") != 0 {
		t.Errorf("global check = %+v", sum.GlobalCheck)
	}
	// 依存先リポジトリ: rack と lodash だけを調べる（GIT 由来、exclude_packages、社内レジストリのものは調べない）
	if sum.Resolve.Public != 2 || sum.Resolve.Found != 2 {
		t.Errorf("resolve = %+v", sum.Resolve)
	}
	if sum.Fetch.Fetched != 2 || sum.Fetch.Pending != 0 {
		t.Errorf("fetch = %+v", sum.Fetch)
	}
	// 使っていないパッケージの advisory（MAL- を含む）は取り込まない
	var n int
	st.DB.QueryRow(`SELECT COUNT(*) FROM advisories`).Scan(&n)
	if n != 4 {
		t.Errorf("advisories = %d, want 4", n)
	}
	// vendor の中のロックファイルは読まない
	st.DB.QueryRow(`SELECT COUNT(*) FROM manifests WHERE path LIKE 'vendor/%'`).Scan(&n)
	if n != 0 {
		t.Errorf("vendor のロックファイルを読みました")
	}
	// GitHub API の消費と状態の保存
	if sum.GitHub.Consumed != 2+2+2+1+2 || sum.GitHub.NotModified != 0 {
		t.Errorf("github = %+v（repo, commits, tree, blob, advisories×2, 301, グローバル DB×2 のはず）", sum.GitHub)
	}
	st.DB.QueryRow(`SELECT COUNT(*) FROM rate_limits WHERE host = ? AND remaining IS NOT NULL`, httpc.HostGitHubAPI).Scan(&n)
	if n != 1 {
		t.Errorf("rate_limits が保存されていません")
	}

	// プライバシー: GitHub 以外へのリクエストに、リポジトリ名、パス、private なパッケージ名が含まれない（設計 §11.2-4）
	secrets := []string{"acme", "secret-app", "private-local-app", "Secret Folder", local, "backend/Gemfile.lock",
		"web/yarn.lock", "ui/pnpm-lock.yaml", "test-token",
		"hidden-gitgem", "corp-internal-gem", "privorg", "internal-ui"}
	checkPrivacy := func() {
		t.Helper()
		net.mu.Lock()
		defer net.mu.Unlock()
		for i, req := range net.requests {
			if net.hosts[i] == httpc.HostGitHubAPI {
				continue
			}
			for _, s := range secrets {
				if strings.Contains(req, s) {
					t.Errorf("%s へのリクエストに %q が含まれています:\n%s", net.hosts[i], s, req)
				}
			}
			// 自分が使っているバージョンも送らない
			for _, v := range []string{"3.0.9", "4.17.20"} {
				if strings.Contains(req, v) {
					t.Errorf("%s へのリクエストにバージョン %q が含まれています:\n%s", net.hosts[i], v, req)
				}
			}
		}
		// GitHub への advisory の問い合わせも、公開の依存先リポジトリだけ
		for i, req := range net.requests {
			if net.hosts[i] == httpc.HostGitHubAPI && strings.Contains(req, "security-advisories") {
				for _, s := range []string{"hidden-gitgem", "corp-internal-gem", "privorg"} {
					if strings.Contains(req, s) {
						t.Errorf("GitHub への advisory の問い合わせに %q が含まれています", s)
					}
				}
			}
		}
	}
	checkPrivacy()

	// 2 回目: 何も変わっていない → GitHub は /rate_limit、HEAD の確認、advisory の 304、OSV は 304。
	// 依存先リポジトリはキャッシュを使うので、レジストリには問い合わせない。
	net.reset()
	sum, err = s.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Match.Changes) != 0 || sum.Manifests != 0 {
		t.Fatalf("2 回目に変化がありました: %+v", sum)
	}
	// 未掲載と確かめた GHSA は、24 時間たつまで問い合わせない
	if len(net.requests) != 7 {
		t.Errorf("2 回目のリクエスト数 = %d, want 7（rate_limit, repo, commits, advisories×2, OSV×2）: %v", len(net.requests), net.paths)
	}
	if sum.Fetch.NotModified != 2 || sum.GitHub.Consumed != 2 || sum.GitHub.NotModified != 2 {
		t.Errorf("fetch = %+v, github = %+v", sum.Fetch, sum.GitHub)
	}
	// 名前が変わったリポジトリは、前回のリダイレクト先に直接問い合わせる（301 で回数を消費しない）
	if n := net.countPath("/repos/lodash/lodash/security-advisories"); n != 0 {
		t.Errorf("リダイレクト元に %d 回問い合わせました", n)
	}

	// 24 時間たつと、未掲載のものだけをもう一度確かめる（掲載済みと確かめたものは問い合わせない）
	net.reset()
	s.Now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	if _, err := s.Run(ctx, Options{Phases: PhaseFetch}); err != nil {
		t.Fatal(err)
	}
	s.Now = nil
	if net.countPath("/advisories/GHSA-rack-repo-0005") != 1 || net.countPath("/advisories/GHSA-rack-mavn-0007") != 0 {
		t.Errorf("確かめ直しの対象が違います: %v", net.paths)
	}

	// repo_only の advisory がグローバル DB（OSV）に入った → global に変わり、未読に戻る
	st.MarkAllRead(ctx, store.EntryFilter{})
	net.reset()
	net.mu.Lock()
	net.zips["RubyGems"] = rubyZip(osvtest.Vuln{ID: "GHSA-rack-repo-0005", Ecosystem: "RubyGems", Package: "rack", Introduced: "3.0.0", Fixed: "3.0.10", Severity: "MODERATE"})
	net.mu.Unlock()
	sum, err = s.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Match.Count("promoted") != 1 || len(sum.Match.Changes) != 1 {
		t.Fatalf("changes = %+v", sum.Match.Changes)
	}
	unread, _ := st.ListEntries(ctx, store.EntryFilter{UnreadOnly: true})
	if len(unread) != 1 || unread[0].VulnID != "GHSA-rack-repo-0005" || unread[0].Kind != "global" {
		t.Errorf("unread = %+v", unread)
	}
	if sum.Rebuild.RepoOnly != 0 {
		t.Errorf("rebuild = %+v", sum.Rebuild)
	}

	// github 方式のロックファイルが更新された → 解消（rack の 2 件）
	net.reset()
	net.mu.Lock()
	net.gemLock, net.headSHA = gemLockFixed, "sha2"
	net.mu.Unlock()
	sum, err = s.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Match.Count("resolved") != 3 || sum.Manifests != 1 {
		t.Fatalf("changes = %+v", sum.Match.Changes)
	}
	checkPrivacy()

	// path 方式で新しいロックファイルが増えた（--repo で対象を絞る）→ そのリポジトリにエントリができる
	os.WriteFile(filepath.Join(local, "Gemfile.lock"), []byte(gemLockVuln), 0o644)
	sum, err = s.Run(ctx, Options{Repo: "private-local-app"})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Match.Count("created") != 3 {
		t.Fatalf("changes = %+v", sum.Match.Changes)
	}
	checkPrivacy()

	// .npmrc を変えると pnpm-lock.yaml を解析し直す（社内スコープを外すと公開扱いになる）
	os.WriteFile(filepath.Join(local, ".npmrc"), []byte("# nothing\n"), 0o644)
	sum, err = s.Run(ctx, Options{Phases: PhaseInventory, Repo: "private-local-app"})
	if err != nil || sum.Manifests != 2 { // ルートの .npmrc は web/yarn.lock と ui/pnpm-lock.yaml の両方に効く
		t.Fatalf("sum = %+v, err = %v", sum, err)
	}
	pubs, _ := st.PublicPackages(ctx, cfg.Privacy.ExcludePackages)
	var names []string
	for _, p := range pubs {
		names = append(names, p.Name.Name())
	}
	if !slices.Contains(names, "@privorg/internal-ui") || slices.Contains(names, "hidden-gitgem") || slices.Contains(names, "corp-internal-gem") {
		t.Errorf("public packages = %v", names)
	}

	// sync_runs が記録される
	st.DB.QueryRow(`SELECT COUNT(*) FROM sync_runs WHERE finished_at IS NOT NULL AND result = 'ok'`).Scan(&n)
	if n != 7 {
		t.Errorf("sync_runs = %d", n)
	}
}

func TestSync_RepoError(t *testing.T) {
	ctx := context.Background()
	t.Setenv("GH_TOKEN", "test-token")
	cfg := &config.Config{Folders: []config.Folder{{Name: "F", Repos: []config.Repo{{GitHub: "acme/not-found"}}}}}
	home := t.TempDir()
	paths := config.Paths{DB: filepath.Join(home, "db.sqlite"), Cache: filepath.Join(home, "cache")}
	st, err := store.Open(ctx, paths.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	net := &fakeNet{zips: map[string][]byte{}}
	s := &Syncer{Config: cfg, Store: st, Paths: paths, Log: io.Discard,
		NewClient: func(token string, l *ratelimit.Limiter) *httpc.Client {
			return httpc.New(httpc.WithGitHubToken(token), httpc.WithCache(st), httpc.WithTransport(net), httpc.WithLimiter(l))
		}}
	sum, err := s.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if sum.ReposFailed != 1 || len(sum.Errors) != 1 || !strings.Contains(sum.Errors[0], "読み取り権限") {
		t.Fatalf("sum = %+v", sum)
	}
	repos, _ := st.Repos(ctx)
	if repos[0].LastError == "" {
		t.Error("last_error が記録されていません")
	}
}

func TestLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "db.sqlite.lock")
	if Running(p) {
		t.Fatal("ロックファイルがないのに実行中になっている")
	}
	unlock, err := lock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock(p); !errors.Is(err, ErrLocked) || !strings.Contains(err.Error(), "実行中") {
		t.Fatalf("2 つ目のロックが取れました: %v", err)
	}
	if !Running(p) {
		t.Error("ロック中なのに実行中にならない")
	}
	unlock()
	if Running(p) {
		t.Error("ロックを外したのに実行中のまま")
	}
	unlock2, err := lock(p)
	if err != nil {
		t.Fatal(err)
	}
	unlock2()
}

func TestSync_RateLimitAndResume(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git がありません")
	}
	ctx := context.Background()
	t.Setenv("GH_TOKEN", "test-token")
	local := filepath.Join(t.TempDir(), "app")
	os.MkdirAll(local, 0o755)
	gitInit(t, local)
	os.WriteFile(filepath.Join(local, "Gemfile.lock"), []byte(`GEM
  remote: https://rubygems.org/
  specs:
    gema (1.0)
    gemb (1.0)
    gemc (1.0)
    gemd (1.0)

PLATFORMS
  ruby

DEPENDENCIES
  gema
  gemb
  gemc
  gemd
`), 0o644)
	cfg := &config.Config{
		GitHub:  config.GitHub{Reserve: 500, MaxRequestsPerSync: 2},
		Folders: []config.Folder{{Name: "F", Repos: []config.Repo{{Path: local, Name: "app"}}}},
	}
	home := t.TempDir()
	paths := config.Paths{DB: filepath.Join(home, "db.sqlite"), Cache: filepath.Join(home, "cache")}
	st, err := store.Open(ctx, paths.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	net := &fakeNet{
		zips:       map[string][]byte{"RubyGems": osvtest.Zip(osvtest.Vuln{ID: "GHSA-xxxx-0000-0001", Ecosystem: "RubyGems", Package: "unused"})},
		gemRepos:   map[string]string{},
		advisories: map[string]string{},
	}
	for _, g := range []string{"gema", "gemb", "gemc", "gemd"} {
		net.gemRepos[g] = "https://github.com/o/" + g
		net.advisories["o/"+g] = "[]"
	}
	now := time.Now()
	var logBuf bytes.Buffer
	s := &Syncer{
		Config: cfg, Store: st, Paths: paths, Log: &logBuf, Now: func() time.Time { return now },
		NewClient: func(token string, l *ratelimit.Limiter) *httpc.Client {
			return httpc.New(httpc.WithGitHubToken(token), httpc.WithCache(st), httpc.WithTransport(net), httpc.WithLimiter(l))
		},
	}
	advisoryRequests := func() []string {
		net.mu.Lock()
		defer net.mu.Unlock()
		var out []string
		for _, p := range net.paths {
			if strings.HasSuffix(p, "/security-advisories") {
				out = append(out, strings.TrimSuffix(strings.TrimPrefix(p, "/repos/"), "/security-advisories"))
			}
		}
		return out
	}

	// 1 回目: 1 回の sync で使える GitHub API は 2 回 → 2 件だけ取得し、残りは次回へ
	sum, err := s.Run(ctx, Options{})
	if err != nil {
		t.Fatalf("%v\n%s", err, logBuf.String())
	}
	first := advisoryRequests()
	if sum.Fetch.Fetched != 2 || sum.Fetch.Pending != 2 || len(sum.Limited) == 0 || len(first) != 2 {
		t.Fatalf("fetch = %+v, limited = %v, requests = %v", sum.Fetch, sum.Limited, first)
	}
	if len(sum.Errors) > 0 {
		t.Fatalf("回数制限で止まったのはエラーではない: %v", sum.Errors)
	}

	// 2 回目: 続きから（残りの 2 件だけ）
	net.reset()
	sum, err = s.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	second := advisoryRequests()
	if sum.Fetch.Fetched != 2 || sum.Fetch.Pending != 0 || sum.Fetch.NewRound || len(second) != 2 {
		t.Fatalf("fetch = %+v, requests = %v", sum.Fetch, second)
	}
	for _, r := range second {
		if slices.Contains(first, r) {
			t.Errorf("取得済みの %s をもう一度取得しました", r)
		}
	}

	// 3 回目: 新しい巡回。すべて 304 なので、上限（2 回）に関係なく全件を確認できる
	net.reset()
	sum, err = s.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !sum.Fetch.NewRound || sum.Fetch.NotModified != 4 || sum.Fetch.Pending != 0 || sum.GitHub.Consumed != 0 {
		t.Fatalf("fetch = %+v, github = %+v", sum.Fetch, sum.GitHub)
	}

	// 4 回目: 残り回数が予備以下 → GitHub の advisory は取得せず、リセット時刻まで止める
	reset := now.Add(40 * time.Minute)
	net.mu.Lock()
	net.remaining, net.resetAt = 500, reset
	net.mu.Unlock()
	net.reset()
	sum, err = s.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(advisoryRequests()); n != 0 || len(sum.Limited) == 0 {
		t.Fatalf("advisory requests = %d, limited = %v", n, sum.Limited)
	}
	var blocked string
	st.DB.QueryRow(`SELECT COALESCE(blocked_until, '') FROM rate_limits WHERE host = ?`, httpc.HostGitHubAPI).Scan(&blocked)
	if !store.ParseTime(blocked).Equal(reset.Truncate(time.Second)) {
		t.Fatalf("blocked_until = %q, want %s", blocked, reset)
	}

	// 5 回目: リセット前は /rate_limit も含めて GitHub に送らない。照合はする
	net.reset()
	sum, err = s.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n := net.countPath("/rate_limit"); n != 0 || sum.RequestsByHost[httpc.HostGitHubAPI] != 0 {
		t.Fatalf("制限中に GitHub に送りました: %v", sum.RequestsByHost)
	}

	// 6 回目: リセット後は /rate_limit で回復を確かめて、自動で解除する
	now = reset.Add(time.Minute)
	net.mu.Lock()
	net.remaining, net.resetAt = 5000, now.Add(time.Hour)
	net.mu.Unlock()
	net.reset()
	sum, err = s.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Fetch.NotModified != 4 || len(sum.Limited) != 0 {
		t.Fatalf("fetch = %+v, limited = %v\n%s", sum.Fetch, sum.Limited, logBuf.String())
	}
	st.DB.QueryRow(`SELECT COALESCE(blocked_until, '') FROM rate_limits WHERE host = ?`, httpc.HostGitHubAPI).Scan(&blocked)
	if blocked != "" {
		t.Errorf("制限が解除されていません: %s", blocked)
	}
}
