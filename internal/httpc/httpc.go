// Package httpc は外部への HTTP 通信を 1 か所に集める。
//
//   - 接続先は許可リストで制限する（リダイレクト先も含む）
//   - User-Agent は汎用の値にする
//   - GitHub のトークンは api.github.com にだけ付ける
//   - ETag / Last-Modified による条件付き取得をする
//   - 接続先ごとのリクエスト数を数える
//   - 回数制限（internal/ratelimit）を接続先ごとに確かめる
package httpc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/ratelimit"
)

// Version は User-Agent に入れるバージョン。
var Version = "dev"

// 許可する接続先。
const (
	HostGitHubAPI = "api.github.com"
	HostOSV       = "osv-vulnerabilities.storage.googleapis.com"
	// 依存先リポジトリの特定に使う（公開レジストリのパッケージ名だけを送る。設計 §11）。
	HostNPMRegistry = "registry.npmjs.org"
	HostRubyGems    = "rubygems.org"
	HostDepsDev     = "api.deps.dev"
)

// DefaultAllowedHosts は既定の許可リスト。
var DefaultAllowedHosts = []string{HostGitHubAPI, HostOSV, HostNPMRegistry, HostRubyGems, HostDepsDev}

// ErrHostNotAllowed は許可リストにない接続先へのリクエスト。
var ErrHostNotAllowed = errors.New("許可されていない接続先です")

// CacheStore は ETag と Last-Modified を保存する先。
type CacheStore interface {
	GetHTTPCache(ctx context.Context, url string) (etag, lastModified string, err error)
	PutHTTPCache(ctx context.Context, url, etag, lastModified string) error
}

// Client は外部通信用のクライアント。
type Client struct {
	hc          *http.Client
	allowed     map[string]bool
	githubToken string
	cache       CacheStore

	limiter *ratelimit.Limiter

	mu          sync.Mutex
	requests    map[string]int
	notModified map[string]int
}

// Option は Client の設定。
type Option func(*Client)

// WithGitHubToken は api.github.com へのリクエストに付けるトークンを設定する。
func WithGitHubToken(token string) Option { return func(c *Client) { c.githubToken = token } }

// WithCache は ETag の保存先を設定する。
func WithCache(s CacheStore) Option { return func(c *Client) { c.cache = s } }

// WithLimiter は回数制限の管理を設定する。
func WithLimiter(l *ratelimit.Limiter) Option { return func(c *Client) { c.limiter = l } }

// WithAllowedHosts は許可リストを置き換える（テスト用）。
func WithAllowedHosts(hosts ...string) Option {
	return func(c *Client) {
		c.allowed = map[string]bool{}
		for _, h := range hosts {
			c.allowed[strings.ToLower(h)] = true
		}
	}
}

// WithTransport は下位の RoundTripper を置き換える（テスト用）。
func WithTransport(rt http.RoundTripper) Option {
	return func(c *Client) { c.hc.Transport = &guard{c: c, next: rt} }
}

// New は Client を作る。
func New(opts ...Option) *Client {
	c := &Client{requests: map[string]int{}, notModified: map[string]int{}}
	c.hc = &http.Client{Timeout: 10 * time.Minute}
	c.hc.Transport = &guard{c: c, next: http.DefaultTransport}
	WithAllowedHosts(DefaultAllowedHosts...)(c)
	for _, o := range opts {
		o(c)
	}
	c.hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("リダイレクトが多すぎます")
		}
		if !c.isAllowed(req.URL) {
			return fmt.Errorf("%w: %s（リダイレクト）", ErrHostNotAllowed, req.URL.Host)
		}
		return nil
	}
	return c
}

func (c *Client) isAllowed(u *url.URL) bool {
	return u.Scheme == "https" && c.allowed[strings.ToLower(u.Hostname())] && u.Port() == ""
}

// guard はすべてのリクエストを許可リストで確かめ、ヘッダーを整える。
type guard struct {
	c    *Client
	next http.RoundTripper
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if !g.c.isAllowed(req.URL) {
		return nil, fmt.Errorf("%w: %s", ErrHostNotAllowed, req.URL.Redacted())
	}
	req = req.Clone(req.Context())
	req.Header.Set("User-Agent", "ghsa-watch/"+Version)
	host := strings.ToLower(req.URL.Hostname())
	if host == HostGitHubAPI {
		if g.c.githubToken != "" {
			req.Header.Set("Authorization", "Bearer "+g.c.githubToken)
		}
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	} else {
		req.Header.Del("Authorization")
	}
	free := isFree(host, req)
	if l := g.c.limiter; l != nil {
		if err := l.Wait(req.Context(), host, free); err != nil {
			return nil, err
		}
	}
	g.c.mu.Lock()
	g.c.requests[host]++
	g.c.mu.Unlock()
	resp, err := g.next.RoundTrip(req)
	if err != nil {
		if g.c.limiter != nil {
			g.c.limiter.Observe(host, free, 0, nil, nil)
		}
		return nil, err
	}
	if resp.StatusCode == http.StatusNotModified {
		g.c.mu.Lock()
		g.c.notModified[host]++
		g.c.mu.Unlock()
	}
	if l := g.c.limiter; l != nil {
		var peek []byte
		if resp.StatusCode == http.StatusForbidden {
			// 回数制限による 403 かを本文で見分ける。読んだ分は戻しておく。
			peek, _ = io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(peek), resp.Body), resp.Body}
		}
		if le := l.Observe(host, free, resp.StatusCode, resp.Header, peek); le != nil {
			resp.Body.Close()
			return nil, le
		}
	}
	return resp, nil
}

// isFree は回数を消費しないリクエストかを返す。
func isFree(host string, req *http.Request) bool {
	return host == HostGitHubAPI && req.URL.Path == "/rate_limit"
}

// Requests は接続先ごとのリクエスト数を返す。
func (c *Client) Requests() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int, len(c.requests))
	for k, v := range c.requests {
		out[k] = v
	}
	return out
}

// NotModified は接続先ごとの 304 の数を返す。
func (c *Client) NotModified() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int, len(c.notModified))
	for k, v := range c.notModified {
		out[k] = v
	}
	return out
}

// Limiter は回数制限の管理を返す（設定していなければ nil）。
func (c *Client) Limiter() *ratelimit.Limiter { return c.limiter }

// TotalRequests はリクエスト数の合計を返す。
func (c *Client) TotalRequests() int {
	n := 0
	for _, v := range c.Requests() {
		n += v
	}
	return n
}

// RequestsSummary は "host=N, ..." の形の要約を返す。
func (c *Client) RequestsSummary() string {
	reqs := c.Requests()
	hosts := make([]string, 0, len(reqs))
	for h := range reqs {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	parts := make([]string, 0, len(hosts))
	for _, h := range hosts {
		parts = append(parts, fmt.Sprintf("%s=%d", h, reqs[h]))
	}
	return strings.Join(parts, ", ")
}

// StatusError は 2xx 以外の応答。
type StatusError struct {
	URL        string
	StatusCode int
	Status     string
	Body       string
}

func (e *StatusError) Error() string {
	msg := fmt.Sprintf("%s: %s", e.URL, e.Status)
	if e.Body != "" {
		msg += ": " + e.Body
	}
	return msg
}

// IsStatus は err が指定したステータスコードの StatusError かを返す。
func IsStatus(err error, code int) bool {
	var se *StatusError
	return errors.As(err, &se) && se.StatusCode == code
}

// Get は GET して本文を返す。2xx 以外は StatusError。
func (c *Client) Get(ctx context.Context, rawURL string, header http.Header) ([]byte, http.Header, error) {
	resp, err := c.do(ctx, rawURL, header)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, resp.Header, statusError(rawURL, resp)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.Header, fmt.Errorf("%s: 本文を読めません: %w", rawURL, err)
	}
	return body, resp.Header, nil
}

func (c *Client) do(ctx context.Context, rawURL string, header http.Header) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	return c.hc.Do(req)
}

func statusError(rawURL string, resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return &StatusError{URL: rawURL, StatusCode: resp.StatusCode, Status: resp.Status, Body: strings.TrimSpace(string(b))}
}

// ConditionalResult は条件付き取得の結果。
type ConditionalResult struct {
	// NotModified は 304 で、手元の内容がそのまま使えること。
	NotModified bool
	// Body は 200 のときの本文の読み出し口。呼び出し側で閉じる。
	Body io.ReadCloser
	// ETag と LastModified は 200 のときの値。Commit で保存する。
	ETag         string
	LastModified string
	// Header は応答のヘッダー（Link などを読むため）。
	Header http.Header
	// FinalURL はリダイレクトをたどった後の URL。
	FinalURL string
}

// GetConditional は保存済みの ETag / Last-Modified を付けて GET する。
// haveLocal が false のとき（手元に前回の内容がないとき）は、条件を付けずに取得する。
// 200 のときは、本文を保存し終えてから Commit を呼んで ETag を保存する。
func (c *Client) GetConditional(ctx context.Context, rawURL string, haveLocal bool) (*ConditionalResult, error) {
	return c.GetConditionalWithHeader(ctx, rawURL, haveLocal, nil)
}

// GetConditionalWithHeader は GetConditional に、リクエストのヘッダーを足したもの。
func (c *Client) GetConditionalWithHeader(ctx context.Context, rawURL string, haveLocal bool, extra http.Header) (*ConditionalResult, error) {
	header := http.Header{}
	for k, vs := range extra {
		for _, v := range vs {
			header.Add(k, v)
		}
	}
	if haveLocal && c.cache != nil {
		etag, lm, err := c.cache.GetHTTPCache(ctx, rawURL)
		if err != nil {
			return nil, err
		}
		if etag != "" {
			header.Set("If-None-Match", etag)
		}
		if lm != "" {
			header.Set("If-Modified-Since", lm)
		}
	}
	resp, err := c.do(ctx, rawURL, header)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotModified {
		resp.Body.Close()
		return &ConditionalResult{NotModified: true, Header: resp.Header, FinalURL: finalURL(resp, rawURL)}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		defer resp.Body.Close()
		return nil, statusError(rawURL, resp)
	}
	return &ConditionalResult{
		Body:         resp.Body,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		Header:       resp.Header,
		FinalURL:     finalURL(resp, rawURL),
	}, nil
}

// finalURL はリダイレクトをたどった後の URL を返す。
func finalURL(resp *http.Response, rawURL string) string {
	if resp.Request != nil && resp.Request.URL != nil {
		return resp.Request.URL.String()
	}
	return rawURL
}

// Commit は条件付き取得で得た ETag / Last-Modified を保存する。
func (c *Client) Commit(ctx context.Context, rawURL string, r *ConditionalResult) error {
	if c.cache == nil || r == nil || r.NotModified {
		return nil
	}
	return c.cache.PutHTTPCache(ctx, rawURL, r.ETag, r.LastModified)
}
