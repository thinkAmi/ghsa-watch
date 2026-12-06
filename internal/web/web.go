// Package web は ghsa-watch serve の人向け画面（設計 §12）。
//
// net/http + html/template + htmx で、テンプレートと静的ファイルは embed で埋め込む。
// 画面は 127.0.0.1 だけで待ち受け、外部とは通信しない（htmx も同梱したものを配る）。
//
// ローカルで動くサーバーでも、ほかのサイトから読み書きされないよう、次のようにしている。
//   - Host ヘッダーが待ち受けているアドレス（127.0.0.1 / localhost）以外なら拒否する（DNS リバインディング対策）
//   - 状態を変える要求（既読・未読、すべて既読、同期）は、htmx の HX-Request ヘッダーがあり、
//     Origin と Sec-Fetch-Site が同じオリジンのものだけ受け付ける（CSRF 対策。カスタムヘッダーは他のサイトから送れない）
//   - Referrer-Policy: no-referrer で、advisory などの外部リンクに画面の URL（リポジトリ名を含む）を送らない
//   - Content-Security-Policy で、同梱したスクリプトとスタイル以外を読み込まない
package web

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/store"
	"github.com/thinkAmi/ghsa-watch/internal/syncer"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/*.js static/*.css
var staticFS embed.FS

// Options は画面の設定。
type Options struct {
	Store *store.Store
	// LockFile は sync の多重起動を防ぐロックファイル。CLI の sync が実行中かを確かめるのに使う。
	LockFile string
	// RunSync は sync を 1 回実行する。log には進捗が書かれる。
	RunSync func(ctx context.Context, log io.Writer) (*syncer.Summary, error)
	// Reserve は GitHub API の予備の回数（表示用）。
	Reserve func() int
	// Now は現在時刻（テスト用）。
	Now func() time.Time
}

// Server は画面の HTTP サーバー。
type Server struct {
	opt     Options
	tmpl    *template.Template
	baseCtx context.Context
	job     syncJob

	mu    sync.RWMutex
	hosts map[string]bool
}

// New は Server を作る。ctx は同期ボタンで実行する sync の親で、取り消すと sync も止まる。
func New(ctx context.Context, opt Options) (*Server, error) {
	tmpl, err := template.New("").Funcs(funcs).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	return &Server{opt: opt, tmpl: tmpl, baseCtx: ctx, hosts: map[string]bool{}}, nil
}

// SetAddr は待ち受けているアドレス（例: 127.0.0.1:8765）を設定する。
// Host ヘッダーがこのアドレスか localhost:<port> のときだけ応答する。
func (s *Server) SetAddr(addr string) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts = map[string]bool{"127.0.0.1:" + port: true, "localhost:" + port: true}
}

func (s *Server) hostAllowed(host string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hosts[host]
}

// Handler は画面のハンドラーを返す。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /ui/tree", s.handleTree)
	mux.HandleFunc("GET /ui/list", s.handleList)
	mux.HandleFunc("GET /ui/sync", s.handleSyncStatus)
	// 詳細を開くと既読にするので、GET でも状態を変える要求として扱う。
	mux.Handle("GET /ui/entries/{id}", s.mutating(s.handleDetail))
	mux.Handle("POST /ui/entries/{id}/unread", s.mutating(s.handleUnread))
	mux.Handle("POST /ui/read-all", s.mutating(s.handleReadAll))
	mux.Handle("POST /ui/sync", s.mutating(s.handleSyncStart))
	return s.guard(mux)
}

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// guard はすべての要求で Host を確かめ、安全のためのヘッダーを付ける。
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.hostAllowed(r.Host) {
			http.Error(w, "このホスト名では応答しません", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// mutating は、状態を変える要求を、この画面の htmx から送られたものだけに限る。
func (s *Server) mutating(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("HX-Request") != "true" {
			http.Error(w, "画面からの操作ではありません", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
			http.Error(w, "別のオリジンからの操作は受け付けません", http.StatusForbidden)
			return
		}
		switch r.Header.Get("Sec-Fetch-Site") {
		case "", "same-origin":
		default:
			http.Error(w, "別のサイトからの操作は受け付けません", http.StatusForbidden)
			return
		}
		h(w, r)
	})
}

// render はテンプレートをバッファに書いてから送る（途中で失敗したときに、壊れた HTML を送らないため）。
func (s *Server) render(w http.ResponseWriter, status int, parts ...part) {
	var buf bytes.Buffer
	for _, p := range parts {
		if err := s.tmpl.ExecuteTemplate(&buf, p.name, p.data); err != nil {
			s.fail(w, err)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

type part struct {
	name string
	data any
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	if errors.Is(err, store.ErrNotFound) {
		status = http.StatusNotFound
	}
	http.Error(w, err.Error(), status)
}

func entryID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("エントリの ID が正しくありません: %w", store.ErrNotFound)
	}
	return id, nil
}
