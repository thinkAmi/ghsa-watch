// Package ratelimit は外部 API の回数制限を接続先ごとに管理する（設計 §10）。
//
//   - 予備の回数（reserve）を下回りそうなら、リクエストを送らずに止める
//   - 1 回の実行で使う回数の上限（budget）に達したら止める
//   - x-ratelimit-* を見て残り回数を更新する
//   - 403 / 429 を受けたら retry-after（なければ 1 分から倍々）まで止める
//   - 止まったら blocked_until を記録し、その時刻までは送らない
//   - 接続先ごとに最小の間隔を空ける
package ratelimit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// State は接続先 1 つの回数制限の状態。DB の rate_limits に保存する。
type State struct {
	Host string
	// Known は Remaining と Limit がわかっているか。
	Known     bool
	Remaining int
	Limit     int
	ResetAt   time.Time
	// BlockedUntil はこの時刻まで送らない。ゼロ値なら制限していない。
	BlockedUntil time.Time
	// Backoff は 2 次制限が続いた回数。
	Backoff int
	Reason  string
}

// Blocked は now の時点で制限中かを返す。
func (s State) Blocked(now time.Time) bool {
	return !s.BlockedUntil.IsZero() && now.Before(s.BlockedUntil)
}

// Store は状態の保存先。
type Store interface {
	LoadRateLimits(ctx context.Context) ([]State, error)
	SaveRateLimit(ctx context.Context, s State) error
}

// ErrLimited は回数制限のため送らなかったこと。
var ErrLimited = errors.New("回数制限")

// LimitError は回数制限のため止まったことの詳細。
type LimitError struct {
	Host   string
	Until  time.Time // ゼロ値なら、この実行の間だけ止める（budget）
	Reason string
}

func (e *LimitError) Error() string {
	if e.Until.IsZero() {
		return fmt.Sprintf("%s: %s", e.Host, e.Reason)
	}
	return fmt.Sprintf("%s: %s（%s まで）", e.Host, e.Reason, e.Until.Local().Format("15:04"))
}

// Is は errors.Is(err, ErrLimited) に対応する。
func (e *LimitError) Is(target error) bool { return target == ErrLimited }

// Limiter は接続先ごとの回数制限を管理する。並行に使える。
type Limiter struct {
	// Now は現在時刻（テスト用）。
	Now func() time.Time
	// Sleep は待つ関数（テスト用）。
	Sleep func(ctx context.Context, d time.Duration) error

	mu          sync.Mutex
	states      map[string]*State
	dirty       map[string]bool
	reserve     map[string]int
	budget      map[string]int
	consumed    map[string]int
	notModified map[string]int
	interval    map[string]time.Duration
	next        map[string]time.Time
	stopped     map[string]*LimitError
}

// New は Limiter を作る。
func New() *Limiter {
	return &Limiter{
		Now:         time.Now,
		Sleep:       sleepCtx,
		states:      map[string]*State{},
		dirty:       map[string]bool{},
		reserve:     map[string]int{},
		budget:      map[string]int{},
		consumed:    map[string]int{},
		notModified: map[string]int{},
		interval:    map[string]time.Duration{},
		next:        map[string]time.Time{},
		stopped:     map[string]*LimitError{},
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (l *Limiter) state(host string) *State {
	s := l.states[host]
	if s == nil {
		s = &State{Host: host}
		l.states[host] = s
	}
	return s
}

// Load は保存した状態を読む。リセット時刻を過ぎた残り回数は、わからないものとして扱う。
func (l *Limiter) Load(ctx context.Context, st Store) error {
	states, err := st.LoadRateLimits(ctx)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	for _, s := range states {
		s := s
		if !s.ResetAt.IsZero() && !now.Before(s.ResetAt) {
			s.Known = false
		}
		l.states[s.Host] = &s
	}
	return nil
}

// Save は変わった状態を保存する。
func (l *Limiter) Save(ctx context.Context, st Store) error {
	l.mu.Lock()
	var states []State
	for h := range l.dirty {
		states = append(states, *l.state(h))
	}
	l.dirty = map[string]bool{}
	l.mu.Unlock()
	for _, s := range states {
		if err := st.SaveRateLimit(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// SetReserve は予備として残す回数を設定する。
func (l *Limiter) SetReserve(host string, n int) { l.mu.Lock(); l.reserve[host] = n; l.mu.Unlock() }

// SetBudget は 1 回の実行で使う回数の上限を設定する。0 以下なら上限なし。
func (l *Limiter) SetBudget(host string, n int) { l.mu.Lock(); l.budget[host] = n; l.mu.Unlock() }

// SetInterval はリクエストの最小の間隔を設定する。
func (l *Limiter) SetInterval(host string, d time.Duration) {
	l.mu.Lock()
	l.interval[host] = d
	l.mu.Unlock()
}

// Reserve は予備の回数を返す。
func (l *Limiter) Reserve(host string) int { l.mu.Lock(); defer l.mu.Unlock(); return l.reserve[host] }

// State は接続先の状態を返す。
func (l *Limiter) State(host string) State { l.mu.Lock(); defer l.mu.Unlock(); return *l.state(host) }

// Consumed は回数制限を消費したリクエストの数を返す（304 は含めない）。
func (l *Limiter) Consumed(host string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.consumed[host]
}

// NotModified は 304 の数を返す。
func (l *Limiter) NotModified(host string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.notModified[host]
}

// Stopped はこの実行で止まった理由を返す。止まっていなければ nil。
func (l *Limiter) Stopped(host string) *LimitError {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stopped[host]
}

// AllStopped は止まった接続先の理由をすべて返す。
func (l *Limiter) AllStopped() []*LimitError {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []*LimitError
	for _, e := range l.stopped {
		out = append(out, e)
	}
	return out
}

// Block は until まで止める。
func (l *Limiter) Block(host string, until time.Time, reason string) *LimitError {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.blockLocked(host, until, reason)
}

func (l *Limiter) blockLocked(host string, until time.Time, reason string) *LimitError {
	s := l.state(host)
	s.BlockedUntil = until
	s.Reason = reason
	l.dirty[host] = true
	e := &LimitError{Host: host, Until: until, Reason: reason}
	l.stopped[host] = e
	return e
}

// Unblock は制限を解除する。
func (l *Limiter) Unblock(host string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.state(host)
	if !s.BlockedUntil.IsZero() || s.Reason != "" || s.Backoff != 0 {
		s.BlockedUntil, s.Reason, s.Backoff = time.Time{}, "", 0
		l.dirty[host] = true
	}
	delete(l.stopped, host)
}

// Update は /rate_limit などで得た残り回数を記録する。
func (l *Limiter) Update(host string, remaining, limit int, reset time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.state(host)
	s.Known, s.Remaining, s.Limit, s.ResetAt = true, remaining, limit, reset
	l.dirty[host] = true
}

// Wait はリクエストを送ってよいかを確かめ、必要なら間隔を空ける。送れないときは *LimitError を返す。
// free は回数を消費しないリクエスト（GitHub の /rate_limit など）。
func (l *Limiter) Wait(ctx context.Context, host string, free bool) error {
	l.mu.Lock()
	if e := l.stopped[host]; e != nil {
		l.mu.Unlock()
		return e
	}
	now := l.Now()
	s := l.state(host)
	if s.Blocked(now) {
		e := &LimitError{Host: host, Until: s.BlockedUntil, Reason: s.Reason}
		if e.Reason == "" {
			e.Reason = "回数制限中"
		}
		l.stopped[host] = e
		l.mu.Unlock()
		return e
	}
	if !free {
		if b := l.budget[host]; b > 0 && l.consumed[host] >= b {
			e := &LimitError{Host: host, Reason: fmt.Sprintf("1 回の実行で使う上限（%d 回）に達しました", b)}
			l.stopped[host] = e
			l.mu.Unlock()
			return e
		}
		if r := l.reserve[host]; s.Known && s.Remaining <= r && now.Before(s.ResetAt) {
			e := l.blockLocked(host, s.ResetAt, fmt.Sprintf("残り回数が予備（%d 回）に達しました", r))
			l.mu.Unlock()
			return e
		}
		l.consumed[host]++
		if s.Known {
			s.Remaining-- // 並行に送るときに予備を割らないよう、先に減らしておく（応答のヘッダーで正しい値になる）
		}
	}
	var wait time.Duration
	if iv := l.interval[host]; iv > 0 {
		at := l.next[host]
		if at.Before(now) {
			at = now
		}
		wait = at.Sub(now)
		l.next[host] = at.Add(iv)
	}
	l.mu.Unlock()
	return l.Sleep(ctx, wait)
}

// IsRateLimited は 403 の応答が回数制限によるものかを返す。body は本文の先頭。
func IsRateLimited(code int, h http.Header, body []byte) bool {
	switch code {
	case http.StatusTooManyRequests:
		return true
	case http.StatusForbidden:
		if h.Get("Retry-After") != "" || h.Get("X-RateLimit-Remaining") == "0" {
			return true
		}
		return bytes.Contains(bytes.ToLower(body), []byte("rate limit"))
	}
	return false
}

// Observe は応答を見て状態を更新する。code が 0 なら送信に失敗したこと。
// 回数制限で止めた場合は *LimitError を返す。
func (l *Limiter) Observe(host string, free bool, code int, h http.Header, body []byte) *LimitError {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	s := l.state(host)
	if !free && (code == 0 || code == http.StatusNotModified) {
		l.consumed[host]--
		if code == http.StatusNotModified {
			l.notModified[host]++
		}
	}
	if h != nil {
		if rem, err := strconv.Atoi(h.Get("X-RateLimit-Remaining")); err == nil {
			s.Known, s.Remaining = true, rem
			if lim, err := strconv.Atoi(h.Get("X-RateLimit-Limit")); err == nil {
				s.Limit = lim
			}
			if reset := parseReset(h.Get("X-RateLimit-Reset"), now); !reset.IsZero() {
				s.ResetAt = reset
			}
			l.dirty[host] = true
		}
	}
	if code != 0 && IsRateLimited(code, h, body) {
		until := parseRetryAfter(h.Get("Retry-After"), now)
		reason := fmt.Sprintf("2 次制限（%d）", code)
		switch {
		case !until.IsZero():
		case s.Known && s.Remaining == 0 && s.ResetAt.After(now):
			until, reason = s.ResetAt, "回数制限（残り 0 回）"
		default:
			// retry-after がなければ 1 分から始めて、続くたびに倍にする（上限 1 時間）。
			d := time.Minute << min(s.Backoff, 6)
			until = now.Add(min(d, time.Hour))
		}
		s.Backoff++
		return l.blockLocked(host, until, reason)
	}
	if code >= 200 && code < 400 && s.Backoff != 0 {
		s.Backoff = 0
		l.dirty[host] = true
	}
	return nil
}

// parseReset は x-ratelimit-reset を読む。GitHub はエポック秒。小さい値は「あと何秒」とみなす。
func parseReset(v string, now time.Time) time.Time {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	if n < 1_000_000_000 {
		return now.Add(time.Duration(n) * time.Second)
	}
	return time.Unix(n, 0)
}

// parseRetryAfter は retry-after（秒、または HTTP の日時）を読む。
func parseRetryAfter(v string, now time.Time) time.Time {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return now.Add(time.Duration(max(n, 1)) * time.Second)
	}
	if t, err := http.ParseTime(v); err == nil {
		return t
	}
	return time.Time{}
}
