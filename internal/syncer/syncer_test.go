package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/thinkAmi/ghsa-watch/internal/config"
	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/osvtest"
	"github.com/thinkAmi/ghsa-watch/internal/store"
)

const gemLockVuln = `GEM
  remote: https://rubygems.org/
  specs:
    rack (3.0.9)

PLATFORMS
  ruby

DEPENDENCIES
  rack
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

// fakeNet は GitHub API と OSV の偽物。すべてのリクエストを記録する。
type fakeNet struct {
	mu       sync.Mutex
	requests []string // リクエストの全文（URL、ヘッダー、ボディ）
	hosts    []string
	gemLock  string
	headSHA  string
	zips     map[string][]byte
}

func (f *fakeNet) RoundTrip(r *http.Request) (*http.Response, error) {
	dump, _ := httputil.DumpRequestOut(r, true)
	f.mu.Lock()
	f.requests = append(f.requests, string(dump))
	f.hosts = append(f.hosts, r.URL.Host)
	gemLock, head := f.gemLock, f.headSHA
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
	}
	return reply(404, nil, nil)
}

func (f *fakeNet) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests, f.hosts = nil, nil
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
	gitInit(t, local)
	os.WriteFile(filepath.Join(local, "web", "yarn.lock"), []byte(yarnLock), 0o644)
	os.MkdirAll(filepath.Join(local, "vendor", "bundle"), 0o755)
	os.WriteFile(filepath.Join(local, "vendor", "bundle", "Gemfile.lock"), []byte(gemLockVuln), 0o644)

	cfg := &config.Config{Folders: []config.Folder{{
		Name: "Secret Folder",
		Repos: []config.Repo{
			{GitHub: "acme/secret-app"},
			{Path: local, Name: "private-local-app"},
		},
	}}}

	home := t.TempDir()
	paths := config.Paths{DB: filepath.Join(home, "db.sqlite"), Cache: filepath.Join(home, "cache")}
	st, err := store.Open(ctx, paths.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	net := &fakeNet{
		gemLock: gemLockVuln,
		headSHA: "sha1",
		zips: map[string][]byte{
			"RubyGems": osvtest.Zip(
				osvtest.Vuln{ID: "GHSA-rack-0000-0001", Ecosystem: "RubyGems", Package: "rack", Introduced: "3.0.0", Fixed: "3.1.9", Severity: "HIGH"},
				osvtest.Vuln{ID: "GHSA-other-000-0002", Ecosystem: "RubyGems", Package: "unused-gem", Severity: "HIGH"},
			),
			"npm": osvtest.Zip(
				osvtest.Vuln{ID: "GHSA-loda-0000-0003", Ecosystem: "npm", Package: "lodash", Fixed: "4.17.21", Severity: "CRITICAL"},
				osvtest.Vuln{ID: "MAL-2026-0004", Ecosystem: "npm", Package: "evil-pkg"},
			),
		},
	}
	var logBuf bytes.Buffer
	s := &Syncer{
		Config: cfg, Store: st, Paths: paths, Out: io.Discard, Log: &logBuf,
		NewClient: func(token string) *httpc.Client {
			return httpc.New(httpc.WithGitHubToken(token), httpc.WithCache(st), httpc.WithTransport(net))
		},
	}

	sum, err := s.Run(ctx, Options{})
	if err != nil {
		t.Fatalf("%v\n%s", err, logBuf.String())
	}
	if len(sum.Errors) > 0 {
		t.Fatalf("errors = %v\n%s", sum.Errors, logBuf.String())
	}
	if got := sum.Match.Count("created"); got != 2 {
		t.Fatalf("created = %d, changes = %+v", got, sum.Match.Changes)
	}
	entries, _ := st.ListEntries(ctx, store.EntryFilter{})
	got := map[string]string{}
	for _, e := range entries {
		got[e.VulnID] = e.RepoName + " " + e.PackageName + " " + e.Versions
	}
	if got["GHSA-rack-0000-0001"] != "secret-app rack 3.0.9" || got["GHSA-loda-0000-0003"] != "private-local-app lodash 4.17.20" {
		t.Fatalf("entries = %v", got)
	}
	// 使っていないパッケージの advisory（MAL- を含む）は取り込まない
	var n int
	st.DB.QueryRow(`SELECT COUNT(*) FROM advisories`).Scan(&n)
	if n != 2 {
		t.Errorf("advisories = %d, want 2", n)
	}
	// vendor の中のロックファイルは読まない
	st.DB.QueryRow(`SELECT COUNT(*) FROM manifests WHERE path LIKE 'vendor/%'`).Scan(&n)
	if n != 0 {
		t.Errorf("vendor のロックファイルを読みました")
	}

	// プライバシー: GitHub 以外へのリクエストに、リポジトリ名やパスが含まれない（設計 §11.2-4）
	secrets := []string{"acme", "secret-app", "private-local-app", "Secret Folder", local, "backend/Gemfile.lock", "web/yarn.lock", "test-token"}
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
		}
	}
	checkPrivacy()

	// 2 回目: HEAD もファイルも zip も変わっていない → GitHub は HEAD の確認だけ、OSV は 304
	net.reset()
	sum, err = s.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Match.Changes) != 0 || sum.Manifests != 0 {
		t.Fatalf("2 回目に変化がありました: %+v", sum)
	}
	if len(net.requests) != 4 {
		t.Errorf("2 回目のリクエスト数 = %d, want 4（repo, commits, OSV×2）", len(net.requests))
	}

	// github 方式のロックファイルが更新された → 解消
	net.reset()
	net.mu.Lock()
	net.gemLock, net.headSHA = gemLockFixed, "sha2"
	net.mu.Unlock()
	sum, err = s.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Match.Count("resolved") != 1 || sum.Manifests != 1 {
		t.Fatalf("changes = %+v", sum.Match.Changes)
	}
	checkPrivacy()

	// path 方式で新しいロックファイルが増えた（--repo で対象を絞る）→ そのリポジトリにエントリができる
	os.WriteFile(filepath.Join(local, "Gemfile.lock"), []byte(gemLockVuln), 0o644)
	sum, err = s.Run(ctx, Options{Repo: "private-local-app"})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Match.Count("created") != 1 {
		t.Fatalf("changes = %+v", sum.Match.Changes)
	}

	// sync_runs が記録される
	st.DB.QueryRow(`SELECT COUNT(*) FROM sync_runs WHERE finished_at IS NOT NULL AND result = 'ok'`).Scan(&n)
	if n != 4 {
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
		NewClient: func(token string) *httpc.Client {
			return httpc.New(httpc.WithGitHubToken(token), httpc.WithCache(st), httpc.WithTransport(net))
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
	unlock, err := lock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock(p); err == nil || !strings.Contains(err.Error(), "実行中") {
		t.Fatalf("2 つ目のロックが取れました: %v", err)
	}
	unlock()
	unlock2, err := lock(p)
	if err != nil {
		t.Fatal(err)
	}
	unlock2()
}
