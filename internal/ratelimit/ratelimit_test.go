package ratelimit

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"
)

type memStore struct{ states map[string]State }

func (m *memStore) LoadRateLimits(context.Context) ([]State, error) {
	var out []State
	for _, s := range m.states {
		out = append(out, s)
	}
	return out, nil
}

func (m *memStore) SaveRateLimit(_ context.Context, s State) error {
	m.states[s.Host] = s
	return nil
}

func newTestLimiter(now *time.Time) *Limiter {
	l := New()
	l.Now = func() time.Time { return *now }
	l.Sleep = func(context.Context, time.Duration) error { return nil }
	return l
}

func headers(remaining, limit int, reset time.Time) http.Header {
	h := http.Header{}
	h.Set("X-RateLimit-Remaining", itoa(remaining))
	h.Set("X-RateLimit-Limit", itoa(limit))
	h.Set("X-RateLimit-Reset", itoa(int(reset.Unix())))
	return h
}

func itoa(n int) string { return strconv.Itoa(n) }

const gh = "api.github.com"

func TestReserve(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	reset := now.Add(30 * time.Minute)
	l := newTestLimiter(&now)
	l.SetReserve(gh, 500)
	ctx := context.Background()

	// 残り 502 → 2 回までは送れる（予備の 500 を割らない）
	l.Update(gh, 502, 5000, reset)
	for i := 0; i < 2; i++ {
		if err := l.Wait(ctx, gh, false); err != nil {
			t.Fatalf("%d 回目: %v", i+1, err)
		}
		l.Observe(gh, false, 200, headers(502-i-1, 5000, reset), nil)
	}
	err := l.Wait(ctx, gh, false)
	var le *LimitError
	if !errors.As(err, &le) || !errors.Is(err, ErrLimited) || !le.Until.Equal(reset) {
		t.Fatalf("予備に達しても止まりません: %v", err)
	}
	// 回数を消費しないリクエストも、制限中は送らない
	if err := l.Wait(ctx, gh, true); err == nil {
		t.Error("制限中に送れました")
	}
	// blocked_until を保存する
	st := &memStore{states: map[string]State{}}
	if err := l.Save(ctx, st); err != nil {
		t.Fatal(err)
	}
	if !st.states[gh].BlockedUntil.Equal(reset) {
		t.Errorf("saved = %+v", st.states[gh])
	}

	// 次の実行: リセット前は止まったまま
	l2 := newTestLimiter(&now)
	l2.Load(ctx, st)
	if err := l2.Wait(ctx, gh, true); err == nil {
		t.Error("リセット前に送れました")
	}
	// リセット後は送れる。残り回数は「わからない」になる
	now = reset.Add(time.Second)
	l3 := newTestLimiter(&now)
	l3.SetReserve(gh, 500)
	l3.Load(ctx, st)
	if s := l3.State(gh); s.Known {
		t.Errorf("リセット後も残り回数を信じています: %+v", s)
	}
	if err := l3.Wait(ctx, gh, false); err != nil {
		t.Errorf("リセット後に送れません: %v", err)
	}
}

func TestBudgetAnd304(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	l := newTestLimiter(&now)
	l.SetBudget(gh, 2)
	ctx := context.Background()
	// 304 は数えない
	for i := 0; i < 5; i++ {
		if err := l.Wait(ctx, gh, false); err != nil {
			t.Fatal(err)
		}
		l.Observe(gh, false, http.StatusNotModified, nil, nil)
	}
	for i := 0; i < 2; i++ {
		if err := l.Wait(ctx, gh, false); err != nil {
			t.Fatal(err)
		}
		l.Observe(gh, false, 200, nil, nil)
	}
	if err := l.Wait(ctx, gh, false); !errors.Is(err, ErrLimited) {
		t.Fatalf("上限に達しても止まりません: %v", err)
	}
	if l.Consumed(gh) != 2 || l.NotModified(gh) != 5 {
		t.Errorf("consumed = %d, notModified = %d", l.Consumed(gh), l.NotModified(gh))
	}
	// 上限はこの実行だけのもので、blocked_until にはしない
	if s := l.State(gh); !s.BlockedUntil.IsZero() {
		t.Errorf("state = %+v", s)
	}
}

func TestSecondaryLimit(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	// retry-after があればそれに従う
	l := newTestLimiter(&now)
	l.Wait(ctx, gh, false)
	le := l.Observe(gh, false, 403, http.Header{"Retry-After": {"120"}}, []byte(`{"message":"You have exceeded a secondary rate limit"}`))
	if le == nil || !le.Until.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("le = %+v", le)
	}

	// retry-after がなければ 1 分から倍々
	host := "rubygems.org"
	l = newTestLimiter(&now)
	for i, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		l.Unblock(host)
		l.state(host).Backoff = i
		le := l.Observe(host, false, 429, http.Header{}, nil)
		if le == nil || !le.Until.Equal(now.Add(want)) {
			t.Errorf("%d 回目: %+v, want %s", i+1, le, want)
		}
	}
	// 成功したら backoff を戻す
	l.Unblock(host)
	l.state(host).Backoff = 3
	l.Observe(host, false, 200, http.Header{}, nil)
	if l.State(host).Backoff != 0 {
		t.Error("backoff が戻りません")
	}

	// 権限不足の 403 は回数制限ではない
	if IsRateLimited(403, http.Header{}, []byte(`{"message":"Resource not accessible by integration"}`)) {
		t.Error("権限不足の 403 を回数制限とみなしました")
	}
	// 残り 0 の 403 はリセット時刻まで
	l = newTestLimiter(&now)
	reset := now.Add(10 * time.Minute)
	le = l.Observe(gh, false, 403, headers(0, 5000, reset), nil)
	if le == nil || !le.Until.Equal(reset) {
		t.Errorf("le = %+v", le)
	}
}

func TestInterval(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	l := newTestLimiter(&now)
	var waits []time.Duration
	l.Sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	l.SetInterval("rubygems.org", 100*time.Millisecond)
	for i := 0; i < 3; i++ {
		l.Wait(context.Background(), "rubygems.org", false)
	}
	if len(waits) != 3 || waits[0] != 0 || waits[1] != 100*time.Millisecond || waits[2] != 200*time.Millisecond {
		t.Errorf("waits = %v", waits)
	}
}
