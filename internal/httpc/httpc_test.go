package httpc

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func resp(code int, body string, header http.Header) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: code, Status: http.StatusText(code), Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

type memCache map[string][2]string

func (m memCache) GetHTTPCache(_ context.Context, url string) (string, string, error) {
	v := m[url]
	return v[0], v[1], nil
}

func (m memCache) PutHTTPCache(_ context.Context, url, etag, lm string) error {
	m[url] = [2]string{etag, lm}
	return nil
}

func TestAllowList(t *testing.T) {
	var seen []*http.Request
	c := New(WithGitHubToken("secret-token"), WithTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, r)
		switch r.URL.Path {
		case "/redirect":
			return resp(http.StatusFound, "", http.Header{"Location": {"https://evil.example.com/steal"}}), nil
		}
		return resp(200, "ok", nil), nil
	})))
	ctx := context.Background()

	for _, u := range []string{
		"https://example.com/",
		"http://api.github.com/repos/o/r",     // https 以外
		"https://api.github.com:8443/repos/x", // ポート指定
		"https://deps.dev/",                   // 第1段階では許可しない
	} {
		if _, _, err := c.Get(ctx, u, nil); !errors.Is(err, ErrHostNotAllowed) {
			t.Errorf("%s: err = %v", u, err)
		}
	}
	if len(seen) != 0 {
		t.Fatalf("許可されていない接続先に送られました: %d 件", len(seen))
	}

	// リダイレクト先も確かめる
	if _, _, err := c.Get(ctx, "https://api.github.com/redirect", nil); !errors.Is(err, ErrHostNotAllowed) {
		t.Errorf("redirect: err = %v", err)
	}
	if len(seen) != 1 {
		t.Errorf("リダイレクト先に送られました: %d 件", len(seen))
	}
}

func TestHeaders(t *testing.T) {
	var seen []*http.Request
	c := New(WithGitHubToken("secret-token"), WithTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, r)
		return resp(200, "ok", nil), nil
	})))
	ctx := context.Background()
	if _, _, err := c.Get(ctx, "https://api.github.com/repos/o/r", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Get(ctx, "https://"+HostOSV+"/npm/all.zip", http.Header{"Authorization": {"Bearer leaked"}}); err != nil {
		t.Fatal(err)
	}
	if got := seen[0].Header.Get("Authorization"); got != "Bearer secret-token" {
		t.Errorf("GitHub の Authorization = %q", got)
	}
	if got := seen[1].Header.Get("Authorization"); got != "" {
		t.Errorf("OSV に Authorization が付きました: %q", got)
	}
	for _, r := range seen {
		if ua := r.Header.Get("User-Agent"); ua != "ghsa-watch/"+Version {
			t.Errorf("User-Agent = %q", ua)
		}
	}
	if c.TotalRequests() != 2 || c.Requests()[HostOSV] != 1 {
		t.Errorf("requests = %v", c.Requests())
	}
}

func TestGetConditional(t *testing.T) {
	const url = "https://" + HostOSV + "/RubyGems/all.zip"
	cache := memCache{}
	var lastIfNoneMatch string
	c := New(WithCache(cache), WithTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		lastIfNoneMatch = r.Header.Get("If-None-Match")
		if lastIfNoneMatch == `"v1"` {
			return resp(http.StatusNotModified, "", nil), nil
		}
		return resp(200, "zip-bytes", http.Header{"Etag": {`"v1"`}, "Last-Modified": {"Mon, 01 Dec 2026 00:00:00 GMT"}}), nil
	})))
	ctx := context.Background()

	r, err := c.GetConditional(ctx, url, true)
	if err != nil {
		t.Fatal(err)
	}
	if r.NotModified || lastIfNoneMatch != "" {
		t.Fatalf("初回は条件なしで取得する: %+v, If-None-Match=%q", r, lastIfNoneMatch)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if string(b) != "zip-bytes" {
		t.Errorf("body = %q", b)
	}
	if err := c.Commit(ctx, url, r); err != nil {
		t.Fatal(err)
	}

	r, err = c.GetConditional(ctx, url, true)
	if err != nil {
		t.Fatal(err)
	}
	if !r.NotModified || lastIfNoneMatch != `"v1"` {
		t.Errorf("2 回目は 304: %+v, If-None-Match=%q", r, lastIfNoneMatch)
	}

	// 手元に内容がなければ、ETag があっても条件を付けない
	r, err = c.GetConditional(ctx, url, false)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.NotModified || lastIfNoneMatch != "" {
		t.Errorf("haveLocal=false: %+v, If-None-Match=%q", r, lastIfNoneMatch)
	}
}

func TestStatusError(t *testing.T) {
	c := New(WithTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		return resp(404, `{"message":"Not Found"}`, nil), nil
	})))
	_, _, err := c.Get(context.Background(), "https://api.github.com/repos/o/private", nil)
	if !IsStatus(err, 404) {
		t.Fatalf("err = %v", err)
	}
}
