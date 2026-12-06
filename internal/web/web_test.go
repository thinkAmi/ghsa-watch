package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/match"
	"github.com/thinkAmi/ghsa-watch/internal/store"
	"github.com/thinkAmi/ghsa-watch/internal/store/storetest"
	"github.com/thinkAmi/ghsa-watch/internal/syncer"
)

const testHost = "127.0.0.1:8765"

func newTestServer(t *testing.T, st *store.Store, opt Options) http.Handler {
	t.Helper()
	opt.Store = st
	if opt.LockFile == "" {
		opt.LockFile = filepath.Join(t.TempDir(), "db.sqlite.lock")
	}
	srv, err := New(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetAddr(testHost)
	return srv.Handler()
}

// do は画面（htmx）からの要求をまねて送る。
func do(t *testing.T, h http.Handler, method, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, target, body)
	r.Host = testHost
	r.Header.Set("HX-Request", "true")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Origin", "http://"+testHost)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func mustContain(t *testing.T, body string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(body, w) {
			t.Errorf("%q がありません", w)
		}
	}
}

func TestIndex(t *testing.T) {
	st := storetest.Seed(t)
	h := newTestServer(t, st, Options{})

	w := do(t, h, "GET", "/", nil)
	if w.Code != 200 {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	mustContain(t, body,
		`<nav id="tree"`, `id="list"`, `id="detail"`, `id="syncbox"`,
		"/static/htmx.min.js",
		// 未読数は「未対応かつ未読」だけ（app_a 1 + web_c 1）。解消済みと not_affected は数えない。
		`aria-label="未読 2 件"`,
		// 既定は未対応のみ。
		`id="row-1"`, `id="row-2"`, `id="row-5"`,
		// repo_only のバッジと、critical / high は赤系。
		"DB 未掲載", `badge sev-high">high`,
	)
	for _, id := range []string{`id="row-3"`, `id="row-4"`} {
		if strings.Contains(body, id) {
			t.Errorf("未対応のみの一覧に %s がある", id)
		}
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Error("CSP がない")
	}
	if w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Error("Referrer-Policy がない")
	}

	// すべて: 解消済みと triage 済みも表示する。
	body = do(t, h, "GET", "/?all=1", nil).Body.String()
	mustContain(t, body, `id="row-3"`, `class="row unread resolved`, "解消 2.2.8", `id="row-4"`, `class="row unread muted`, "影響なし")

	// リポジトリで絞ると、そのリポジトリだけ。リポジトリ名の列は出さない。
	body = do(t, h, "GET", "/?repo=app_a", nil).Body.String()
	mustContain(t, body, `id="row-1"`, `aria-current="page"`)
	if strings.Contains(body, `id="row-5"`) || strings.Contains(body, `class="repo"`) {
		t.Error("repo=app_a の一覧にほかのリポジトリがある")
	}

	// フォルダで絞ると、配下のリポジトリをまとめて、リポジトリ名付きで表示する。
	body = do(t, h, "GET", "/?folder=Node", nil).Body.String()
	mustContain(t, body, `id="row-5"`, `<span class="repo">web_c</span>`)
	if strings.Contains(body, `id="row-1"`) {
		t.Error("folder=Node の一覧に Rails のエントリがある")
	}

	// ?entry= で開いたときは、詳細を読み込む。
	body = do(t, h, "GET", "/?entry=1", nil).Body.String()
	mustContain(t, body, `hx-get="/ui/entries/1" hx-trigger="load"`, `class="row unread selected"`)
}

func TestDetailMarksRead(t *testing.T) {
	ctx := context.Background()
	st := storetest.Seed(t)
	h := newTestServer(t, st, Options{})

	w := do(t, h, "GET", "/ui/entries/1?repo=app_a", nil)
	if w.Code != 200 {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	mustContain(t, body,
		"GHSA-aaaa-aaaa-aaaa", "rack のヘッダー処理の不具合", "&lt; 3.1.9", "3.1.9",
		"https://github.com/rack/rack/security/advisories/GHSA-aaaa-aaaa-aaaa",
		// advisory の本文はエスケープして出す。
		"Details of &lt;rack&gt; issue.",
		"Gemfile.lock",
		// 一覧の行とツリーも更新する（out-of-band）。
		`id="row-1"`, `hx-swap-oob="true"`, `class="row read selected"`,
		`<nav id="tree"`,
	)
	d, _ := st.GetEntry(ctx, 1)
	if d.Unread {
		t.Error("詳細を開いても既読にならない")
	}

	// 未読に戻す。
	do(t, h, "POST", "/ui/entries/1/unread", nil)
	d, _ = st.GetEntry(ctx, 1)
	if !d.Unread {
		t.Error("未読に戻らない")
	}

	if w := do(t, h, "GET", "/ui/entries/999", nil); w.Code != 404 {
		t.Errorf("存在しない ID: status = %d", w.Code)
	}
}

// 画面では triage を記録しない（設計 §12.5）。CLI で記録したものだけを読み取り専用で表示する。
func TestTriageReadOnly(t *testing.T) {
	ctx := context.Background()
	st := storetest.Seed(t)
	h := newTestServer(t, st, Options{})

	// 記録がなければ、triage の欄を出さない。
	body := do(t, h, "GET", "/ui/entries/5", nil).Body.String()
	if strings.Contains(body, "<h3>triage</h3>") {
		t.Error("記録がないのに triage の欄が出る")
	}

	note := "該当機能を使っていない"
	if err := st.SetTriage(ctx, 5, "investigating", &note, "agent"); err != nil {
		t.Fatal(err)
	}
	body = do(t, h, "GET", "/ui/entries/5", nil).Body.String()
	mustContain(t, body, "<h3>triage</h3>", "調査中", note, "AI エージェントが")
	for _, ng := range []string{"<form", "<select", "<textarea"} {
		if strings.Contains(body, ng) {
			t.Errorf("triage の入力欄 %s が残っている", ng)
		}
	}

	// 記録する経路はない。
	w := do(t, h, "POST", "/ui/entries/5/triage", url.Values{"status": {"not_affected"}})
	if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST triage: status = %d", w.Code)
	}
	if d, _ := st.GetEntry(ctx, 5); d.TriageStatus != "investigating" {
		t.Errorf("triage が書き換わった: %q", d.TriageStatus)
	}
}

func TestReadAll(t *testing.T) {
	ctx := context.Background()
	st := storetest.Seed(t)
	h := newTestServer(t, st, Options{})

	// フォルダで実行すると、配下の（未対応の）未読だけを既読にする。
	w := do(t, h, "POST", "/ui/read-all?folder=Rails", nil)
	if w.Code != 200 {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	for id, wantUnread := range map[int64]bool{1: false, 3: true, 4: true, 5: true} {
		d, _ := st.GetEntry(ctx, id)
		if d.Unread != wantUnread {
			t.Errorf("#%d unread = %v, want %v", id, d.Unread, wantUnread)
		}
	}
	// 「すべて」の表示中なら、解消済みと triage 済みも既読にする。
	do(t, h, "POST", "/ui/read-all?repo=app_b&all=1", nil)
	for _, id := range []int64{3, 4} {
		if d, _ := st.GetEntry(ctx, id); d.Unread {
			t.Errorf("#%d が既読にならない", id)
		}
	}
}

func TestRepoOnlyFilter(t *testing.T) {
	ctx := context.Background()
	st := storetest.Seed(t)
	h := newTestServer(t, st, Options{})

	// 切り替えのないときは、DB 未掲載の件数をツリーに出し、一覧は全種類。
	body := do(t, h, "GET", "/", nil).Body.String()
	mustContain(t, body, `aria-label="うち DB 未掲載 1 件"`, `aria-pressed="false"`, `href="/?kind=repo_only"`)
	if !strings.Contains(body, `id="row-5"`) {
		t.Error("切り替えなしで global のエントリが出ない")
	}

	w := do(t, h, "GET", "/?kind=repo_only", nil)
	if w.Code != 200 {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	body = w.Body.String()
	mustContain(t, body,
		`id="row-1"`, `aria-pressed="true"`,
		// 切り替えを戻すリンクと、条件を保ったツリーと「未対応のみ / すべて」のリンク。
		`href="/"`, `href="/?folder=Rails&amp;kind=repo_only"`, `href="/?all=1&amp;kind=repo_only"`,
	)
	if strings.Contains(body, `id="row-5"`) {
		t.Error("DB 未掲載の絞り込みで global のエントリが出る")
	}

	// 該当がなければ、そう表示する。
	body = do(t, h, "GET", "/ui/list?folder=Node&kind=repo_only", nil).Body.String()
	mustContain(t, body, "未対応の DB 未掲載のエントリはありません。")

	// 「すべて既読」は DB 未掲載のものだけを既読にする。
	if w := do(t, h, "POST", "/ui/read-all?kind=repo_only", nil); w.Code != 200 {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	for id, wantUnread := range map[int64]bool{storetest.EntryRepoOnly: false, storetest.EntryOtherFolder: true} {
		if d, _ := st.GetEntry(ctx, id); d.Unread != wantUnread {
			t.Errorf("#%d unread = %v, want %v", id, d.Unread, wantUnread)
		}
	}
}

func TestGuards(t *testing.T) {
	st := storetest.Seed(t)
	h := newTestServer(t, st, Options{})
	send := func(method, target, host string, hdr map[string]string) int {
		r := httptest.NewRequest(method, target, nil)
		r.Host = host
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// DNS リバインディング: 待ち受けているアドレス以外の Host は拒否する。
	if code := send("GET", "/", "evil.example:8765", nil); code != http.StatusMisdirectedRequest {
		t.Errorf("別の Host: status = %d", code)
	}
	if code := send("GET", "/", "localhost:8765", nil); code != 200 {
		t.Errorf("localhost: status = %d", code)
	}
	// CSRF: HX-Request がない、別のオリジン、別のサイトからの要求は受け付けない。
	hx := map[string]string{"HX-Request": "true"}
	cases := []struct {
		name string
		hdr  map[string]string
	}{
		{"HX-Request なし", nil},
		{"別のオリジン", map[string]string{"HX-Request": "true", "Origin": "https://evil.example"}},
		{"別のサイト", map[string]string{"HX-Request": "true", "Sec-Fetch-Site": "cross-site"}},
	}
	for _, c := range cases {
		for _, target := range []string{"/ui/entries/1", "/ui/read-all"} {
			method := "POST"
			if target == "/ui/entries/1" {
				method = "GET" // 詳細は既読にするので、GET でも同じ扱い
			}
			if code := send(method, target, testHost, c.hdr); code != http.StatusForbidden {
				t.Errorf("%s %s: status = %d", c.name, target, code)
			}
		}
	}
	if d, _ := st.GetEntry(context.Background(), 1); !d.Unread {
		t.Error("拒否した要求で既読になった")
	}
	if code := send("GET", "/ui/entries/1", testHost, hx); code != 200 {
		t.Errorf("画面からの要求: status = %d", code)
	}
	// 静的ファイルは埋め込んだものを配る。
	if code := send("GET", "/static/htmx.min.js", testHost, nil); code != 200 {
		t.Errorf("htmx.min.js: status = %d", code)
	}
	if code := send("GET", "/static/README.md", testHost, nil); code != 404 {
		t.Errorf("README.md は配らない: status = %d", code)
	}
}

func TestSync(t *testing.T) {
	st := storetest.Seed(t)
	release := make(chan struct{})
	started := make(chan struct{})
	h := newTestServer(t, st, Options{
		RunSync: func(ctx context.Context, log io.Writer) (*syncer.Summary, error) {
			io.WriteString(log, "OSV の all.zip を取得しています\n")
			close(started)
			<-release
			id, err := st.StartSyncRun(ctx)
			if err != nil {
				return nil, err
			}
			st.FinishSyncRun(ctx, id, store.SyncRunRecord{Command: "sync", Result: "ok"})
			return &syncer.Summary{Match: match.Result{Changes: []match.Change{{Event: "created"}, {Event: "resolved"}}}}, nil
		},
	})

	w := do(t, h, "POST", "/ui/sync?run=0", nil)
	if w.Code != 200 {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	<-started
	body := do(t, h, "GET", "/ui/sync?run=0", nil).Body.String()
	mustContain(t, body, "同期中", "OSV の all.zip を取得しています", `hx-trigger="every 2s"`, "disabled")

	// 実行中にもう一度押しても、2 つ目は始めない（RunSync の started を 2 回 close すると panic する）。
	do(t, h, "POST", "/ui/sync?run=0", nil)

	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		w = do(t, h, "GET", "/ui/sync?run=0", nil)
		if !strings.Contains(w.Body.String(), "同期中") || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mustContain(t, w.Body.String(), "新着 1 件、解消 1 件", `hx-trigger="every 15s"`)
	// 新しい sync が終わったので、ツリーと一覧を読み直させる。
	if w.Header().Get("HX-Trigger") != "ghsa-refresh" {
		t.Errorf("HX-Trigger = %q", w.Header().Get("HX-Trigger"))
	}
	run, _ := st.LastSyncRun(context.Background())
	w = do(t, h, "GET", "/ui/sync?run="+itoa(run.ID), nil)
	if w.Header().Get("HX-Trigger") != "" {
		t.Error("表示済みの sync で再読み込みさせている")
	}
}

func TestSync_LockedByCLI(t *testing.T) {
	st := storetest.Seed(t)
	lockFile := filepath.Join(t.TempDir(), "db.sqlite.lock")
	called := false
	h := newTestServer(t, st, Options{
		LockFile: lockFile,
		RunSync: func(ctx context.Context, log io.Writer) (*syncer.Summary, error) {
			called = true
			return nil, errors.New("呼ばれないはず")
		},
	})
	unlock := holdLock(t, lockFile)
	defer unlock()

	body := do(t, h, "POST", "/ui/sync?run=0", nil).Body.String()
	mustContain(t, body, "CLI で sync を実行中です", "disabled")
	if called {
		t.Error("CLI の sync の実行中に、画面からも sync を始めた")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// holdLock は CLI の sync の実行中をまねて、ロックファイルを別のファイル記述子でロックする。
func holdLock(t *testing.T, p string) func() {
	t.Helper()
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}
}
