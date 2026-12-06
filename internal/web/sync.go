package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/syncer"
)

// syncJob は、同期ボタンで serve のプロセスの中で実行している sync の状態。
type syncJob struct {
	mu         sync.Mutex
	running    bool
	startedAt  time.Time
	finishedAt time.Time
	log        lastLine
	message    string
	err        string
}

// lastLine は、sync の進捗のうち最後の 1 行を覚える io.Writer。
type lastLine struct {
	mu   sync.Mutex
	line string
}

func (l *lastLine) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range strings.Split(string(p), "\n") {
		if s = strings.TrimSpace(s); s != "" {
			l.line = s
		}
	}
	return len(p), nil
}

func (l *lastLine) get() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.line
}

func (l *lastLine) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.line = ""
}

// startSync は sync をバックグラウンドで始める。すでに実行中なら false を返す。
func (s *Server) startSync() bool {
	j := &s.job
	j.mu.Lock()
	if j.running {
		j.mu.Unlock()
		return false
	}
	j.running = true
	j.startedAt = s.opt.Now()
	j.message, j.err = "", ""
	j.log.reset()
	j.mu.Unlock()

	go func() {
		var sum *syncer.Summary
		var err error
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("sync が異常終了しました: %v", p)
			}
			j.mu.Lock()
			defer j.mu.Unlock()
			j.running = false
			j.finishedAt = s.opt.Now()
			j.message = summaryText(sum)
			switch {
			case errors.Is(err, syncer.ErrLocked):
				j.err = "別の sync（CLI）が実行中です"
			case err != nil:
				j.err = err.Error()
			case sum != nil && len(sum.Errors) > 0:
				j.err = fmt.Sprintf("一部の処理でエラーがありました（%d 件）。詳しくは ghsa-watch status", len(sum.Errors))
			}
		}()
		sum, err = s.opt.RunSync(s.baseCtx, &j.log)
	}()
	return true
}

func summaryText(sum *syncer.Summary) string {
	if sum == nil {
		return ""
	}
	m := sum.Match
	parts := []string{fmt.Sprintf("新着 %d 件", m.Count("created"))}
	for _, ev := range []struct{ key, label string }{
		{"promoted", "DB 掲載"}, {"reopened", "再発"}, {"resolved", "解消"}, {"severity_up", "深刻度↑"}, {"withdrawn", "取り下げ"},
	} {
		if n := m.Count(ev.key); n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d 件", ev.label, n))
		}
	}
	text := strings.Join(parts, "、")
	if g := sum.GitHub; g.Consumed > 0 {
		text += fmt.Sprintf("。GitHub API 消費 %d 回", g.Consumed)
	}
	if len(sum.Limited) > 0 {
		text += "。回数制限のため一部を次回に回しました"
	}
	return text
}

type syncView struct {
	Running   bool   // この画面から始めた sync が実行中
	External  bool   // CLI の sync が実行中
	Progress  string // 実行中の sync の最後の進捗
	Elapsed   string
	Message   string // 最後に画面から実行した sync の結果
	Error     string
	LastRun   string // 最終 sync の日時
	LastNote  string
	KnownRun  int64 // 画面が表示しているデータの、最終 sync の ID
	API       string
	APIWarn   string
	PollURL   string
	PollEvery string
	StartURL  string
}

func (s *Server) buildSync(ctx context.Context) syncView {
	now := s.opt.Now()
	j := &s.job
	j.mu.Lock()
	v := syncView{Running: j.running, Message: j.message, Error: j.err}
	if j.running {
		v.Progress = j.log.get()
		v.Elapsed = fmt.Sprintf("%d 秒", int(now.Sub(j.startedAt).Seconds()))
	}
	j.mu.Unlock()
	if !v.Running && s.opt.LockFile != "" {
		v.External = syncer.Running(s.opt.LockFile)
	}

	if run, err := s.opt.Store.LastSyncRun(ctx); err == nil && run != nil {
		v.KnownRun = run.ID
		v.LastRun = formatLocal(run.StartedAt, "2006-01-02 15:04")
		var notes []string
		if run.Command != "" && run.Command != "sync" {
			notes = append(notes, run.Command)
		}
		if run.Limited != "" {
			notes = append(notes, "一部取得を省略")
		}
		switch run.Result {
		case "partial":
			notes = append(notes, "一部エラー")
		case "error":
			notes = append(notes, "エラー")
		}
		v.LastNote = strings.Join(notes, "、")
	}

	v.API = "まだ確認していません"
	if states, err := s.opt.Store.LoadRateLimits(ctx); err == nil {
		for _, st := range states {
			if st.Host != httpc.HostGitHubAPI {
				continue
			}
			reserve := 0
			if s.opt.Reserve != nil {
				reserve = s.opt.Reserve()
			}
			if st.Known && now.Before(st.ResetAt) {
				v.API = fmt.Sprintf("残り %d / %d（予備 %d）", st.Remaining, st.Limit, reserve)
			} else {
				v.API = fmt.Sprintf("リセット済み（予備 %d）", reserve)
			}
			if st.Blocked(now) {
				v.APIWarn = fmt.Sprintf("制限中（%s まで）", st.BlockedUntil.Local().Format("15:04"))
			}
		}
	}

	known := strconv.FormatInt(v.KnownRun, 10)
	v.PollURL = "/ui/sync?run=" + known
	v.StartURL = "/ui/sync?run=" + known
	v.PollEvery = "15s"
	if v.Running || v.External {
		v.PollEvery = "2s"
	}
	return v
}

// refreshIfNewRun は、画面が表示しているより新しい sync が終わっていれば、
// ツリーと一覧を読み直すイベント（ghsa-refresh）を送る。CLI で実行した sync も対象。
func refreshIfNewRun(w http.ResponseWriter, r *http.Request, v syncView) {
	known, err := strconv.ParseInt(r.URL.Query().Get("run"), 10, 64)
	if err != nil {
		return
	}
	if v.KnownRun != known {
		w.Header().Set("HX-Trigger", "ghsa-refresh")
	}
}

func (s *Server) handleSyncStatus(w http.ResponseWriter, r *http.Request) {
	v := s.buildSync(r.Context())
	refreshIfNewRun(w, r, v)
	s.render(w, http.StatusOK, part{"syncbox", v})
}

func (s *Server) handleSyncStart(w http.ResponseWriter, r *http.Request) {
	if !syncer.Running(s.opt.LockFile) {
		s.startSync()
	}
	v := s.buildSync(r.Context())
	refreshIfNewRun(w, r, v)
	s.render(w, http.StatusOK, part{"syncbox", v})
}
