package resolve

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/pubpkg"
)

func TestGitHubRepo(t *testing.T) {
	cases := map[string]string{
		"https://github.com/rack/rack":                      "rack/rack",
		"git+https://github.com/lodash/lodash.git":          "lodash/lodash",
		"git://github.com/Foo/Bar.js.git":                   "foo/bar.js",
		"git+ssh://git@github.com/owner/repo.git":           "owner/repo",
		"git@github.com:owner/repo.git":                     "owner/repo",
		"https://www.github.com/owner/repo/tree/main/pkg/x": "owner/repo",
		"https://github.com/owner/repo#readme":              "owner/repo",
		"https://github.com/owner/repo/issues":              "owner/repo",
		"https://github.com/sponsors/someone":               "",
		"https://github.com/owner":                          "",
		"https://gitlab.com/owner/repo":                     "",
		"https://notgithub.com/owner/repo":                  "",
		"https://owner.github.io/repo":                      "",
		"":                                                  "",
	}
	for in, want := range cases {
		if got := GitHubRepo(in); got != want {
			t.Errorf("GitHubRepo(%q) = %q, want %q", in, got, want)
		}
	}
}

type fake struct {
	routes map[string]string // host+path → JSON
	seen   []string
}

func (f *fake) RoundTrip(r *http.Request) (*http.Response, error) {
	key := r.URL.Host + r.URL.EscapedPath()
	f.seen = append(f.seen, key)
	body, ok := f.routes[key]
	code := 200
	if !ok {
		code, body = 404, `{"error":"not found"}`
	}
	return &http.Response{StatusCode: code, Status: fmt.Sprint(code), Header: http.Header{}, Body: io.NopCloser(bytes.NewBufferString(body)), Request: r}, nil
}

func name(t *testing.T, eco, n string) pubpkg.Name {
	t.Helper()
	v, err := pubpkg.New(eco, n)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestResolve(t *testing.T) {
	f := &fake{routes: map[string]string{
		"registry.npmjs.org/@babel%2Fcore/latest": `{"repository":{"type":"git","url":"https://github.com/babel/babel.git","directory":"packages/babel-core"}}`,
		"registry.npmjs.org/shorthand/latest":     `{"repository":"someone/shorthand"}`,
		"registry.npmjs.org/nolink/latest":        `{"homepage":"https://example.com"}`,
		"rubygems.org/api/v1/gems/rack.json":      `{"source_code_uri":null,"homepage_uri":"https://github.com/rack/rack"}`,
		"rubygems.org/api/v1/gems/nolinkgem.json": `{"homepage_uri":"https://example.com"}`,
		// deps.dev は既定のバージョンのリンクを返す
		"api.deps.dev/v3/systems/npm/packages/nolink":                      `{"versions":[{"versionKey":{"version":"1.0.0"},"isDefault":false},{"versionKey":{"version":"2.0.0"},"isDefault":true}]}`,
		"api.deps.dev/v3/systems/npm/packages/nolink/versions/2.0.0":       `{"links":[{"label":"HOMEPAGE","url":"https://example.com"}],"relatedProjects":[{"projectKey":{"id":"github.com/nolink/nolink"},"relationType":"SOURCE_REPO"}]}`,
		"api.deps.dev/v3/systems/rubygems/packages/nolinkgem":              `{"versions":[{"versionKey":{"version":"0.1"},"isDefault":true}]}`,
		"api.deps.dev/v3/systems/rubygems/packages/nolinkgem/versions/0.1": `{"links":[]}`,
	}}
	r := &Resolver{Client: httpc.New(httpc.WithTransport(f))}
	ctx := context.Background()
	cases := []struct {
		eco, name string
		want      Result
	}{
		{pubpkg.NPM, "@babel/core", Result{Repo: "babel/babel", Via: httpc.HostNPMRegistry}},
		{pubpkg.NPM, "shorthand", Result{Repo: "someone/shorthand", Via: httpc.HostNPMRegistry}},
		{pubpkg.NPM, "nolink", Result{Repo: "nolink/nolink", Via: httpc.HostDepsDev}},
		{pubpkg.RubyGems, "rack", Result{Repo: "rack/rack", Via: httpc.HostRubyGems}},
		{pubpkg.RubyGems, "nolinkgem", Result{Note: NoteNoGitHub}},
		{pubpkg.NPM, "not-in-registry", Result{Note: NoteNotInRegistry}},
	}
	for _, c := range cases {
		got, err := r.Resolve(ctx, name(t, c.eco, c.name))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
	// レジストリにない名前（private パッケージかもしれない）は deps.dev に送らない
	for _, s := range f.seen {
		if strings.HasPrefix(s, "api.deps.dev") && strings.Contains(s, "not-in-registry") {
			t.Errorf("レジストリにない名前を deps.dev に送りました: %s", s)
		}
	}
}

func TestResolve_TransientError(t *testing.T) {
	c := httpc.New(httpc.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Status: "503", Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})))
	r := &Resolver{Client: c}
	if _, err := r.Resolve(context.Background(), name(t, pubpkg.NPM, "lodash")); err == nil {
		t.Error("503 がエラーになりません（次回やり直すため、結果を記録してはいけない）")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
