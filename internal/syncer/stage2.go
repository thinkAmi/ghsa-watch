package syncer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/advisory"
	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/pubpkg"
	"github.com/thinkAmi/ghsa-watch/internal/ratelimit"
	"github.com/thinkAmi/ghsa-watch/internal/resolve"
	"github.com/thinkAmi/ghsa-watch/internal/store"
)

// SourceRepoTTL は依存先リポジトリの特定結果を使い続ける期間（設計 §6）。
const SourceRepoTTL = 30 * 24 * time.Hour

// 接続先ごとのリクエストの最小の間隔と、依存先リポジトリの特定での並列数。
// rubygems.org の API は 1 秒に 10 回までなので、間を空ける。
var (
	hostIntervals = map[string]time.Duration{
		httpc.HostRubyGems:    120 * time.Millisecond,
		httpc.HostNPMRegistry: 20 * time.Millisecond,
		httpc.HostDepsDev:     50 * time.Millisecond,
	}
	resolveWorkers = map[string]int{pubpkg.NPM: 8, pubpkg.RubyGems: 3}
)

func (s *Syncer) configureLimiter(l *ratelimit.Limiter, token string) {
	reserve := s.Config.GitHub.Reserve
	if token == "" {
		// 予備は、同じトークンを使う gh などのために残す分。トークンがなければ（IP 単位の上限なので）残さない。
		reserve = 0
	}
	l.SetReserve(httpc.HostGitHubAPI, reserve)
	l.SetBudget(httpc.HostGitHubAPI, s.Config.GitHub.MaxRequestsPerSync)
	for h, d := range hostIntervals {
		l.SetInterval(h, d)
	}
}

func (s *Syncer) githubBase() string {
	if s.GitHubBaseURL != "" {
		return strings.TrimRight(s.GitHubBaseURL, "/")
	}
	return "https://" + httpc.HostGitHubAPI
}

// preflight は GET /rate_limit（回数を消費しない）で GitHub API の残り回数を確かめる（設計 §10.2 の 1・3）。
//   - 制限中（blocked_until の前）なら、/rate_limit も呼ばずに GitHub への問い合わせを省略する
//   - blocked_until を過ぎていれば、回復を確かめて制限を解除する
//   - 残り回数が予備以下なら、リセット時刻まで止める
//   - 見込み回数が使える回数を超えるなら、できる範囲だけ実行する
func (s *Syncer) preflight(ctx context.Context, client *httpc.Client, l *ratelimit.Limiter, sum *Summary, githubRepos int, opt Options) {
	const host = httpc.HostGitHubAPI
	now := s.now()
	st := l.State(host)
	if st.Blocked(now) {
		msg := fmt.Sprintf("GitHub API は %s まで制限中です（%s）。GitHub への問い合わせを省略します", st.BlockedUntil.Local().Format("15:04"), st.Reason)
		s.addLimited(sum, msg)
		s.logf("%s", msg)
		// Wait で同じ理由を返すよう、この実行の間は止めておく。
		l.Block(host, st.BlockedUntil, st.Reason)
		return
	}
	body, _, err := client.Get(ctx, s.githubBase()+"/rate_limit", http.Header{"Accept": {"application/vnd.github+json"}})
	if err != nil {
		s.logf("警告: GitHub API の残り回数を確認できません: %v", err)
		return
	}
	var rl struct {
		Resources struct {
			Core struct {
				Limit     int   `json:"limit"`
				Remaining int   `json:"remaining"`
				Reset     int64 `json:"reset"`
			} `json:"core"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(body, &rl); err != nil || rl.Resources.Core.Limit == 0 {
		s.logf("警告: GitHub API の残り回数を読めません")
		return
	}
	core := rl.Resources.Core
	reset := time.Unix(core.Reset, 0)
	l.Update(host, core.Remaining, core.Limit, reset)
	if !st.BlockedUntil.IsZero() {
		l.Unblock(host)
		s.logf("GitHub API の制限を解除しました（残り %d / %d）", core.Remaining, core.Limit)
	}
	reserve := l.Reserve(host)
	available := core.Remaining - reserve
	if available <= 0 {
		le := l.Block(host, reset, fmt.Sprintf("残り回数（%d 回）が予備（%d 回）以下です", core.Remaining, reserve))
		msg := fmt.Sprintf("GitHub API: %s。GitHub への問い合わせを省略します", le.Error())
		s.addLimited(sum, msg)
		s.logf("%s", msg)
		return
	}
	available = min(available, s.Config.GitHub.MaxRequestsPerSync)

	// 見込み回数: 監視対象（github 方式）ごとに 2 回 + 依存先リポジトリごとに 1 回 ×（1 - 前回の 304 の割合）
	estimate := githubRepos * 2
	if opt.has(PhaseFetch) {
		if qs, err := s.Store.FetchQueueStats(ctx); err == nil {
			n := qs.Pending
			if n == 0 {
				n = qs.Total
			}
			ratio := 0.0
			if qs.WithStatus > 0 {
				ratio = float64(qs.NotModified) / float64(qs.WithStatus)
			}
			estimate += int(float64(n)*(1-ratio)) + 1
		}
	}
	if estimate > available {
		s.logf("GitHub API: 見込み %d 回に対して使えるのは %d 回のため、できる範囲だけ実行します（残りは次回）", estimate, available)
	}
}

// ResolveResult は依存先リポジトリの特定の結果。
type ResolveResult struct {
	// Public は第三者に問い合わせてよいパッケージの数。
	Public int
	// Targets は今回調べた数（キャッシュが切れたもの、まだ調べていないもの）。
	Targets int
	// Found は特定できた数、NotFound は特定できなかった数。
	Found    int
	NotFound int
	// Deferred は回数制限のため次回に回した数、Failed は一時的な失敗。
	Deferred int
	Failed   int
	Errors   []string
}

// resolvePackages は依存先リポジトリを特定する（設計 §7 の 3）。
func (s *Syncer) resolvePackages(ctx context.Context, client *httpc.Client, sum *Summary, opt Options) {
	pkgs, err := s.Store.PublicPackages(ctx, s.Config.Privacy.ExcludePackages)
	if err != nil {
		sum.Errors = append(sum.Errors, err.Error())
		return
	}
	res := &sum.Resolve
	res.Public = len(pkgs)
	stale := s.now().Add(-SourceRepoTTL)
	byEco := map[string][]store.PublicPackage{}
	for _, p := range pkgs {
		if opt.Full || p.ResolvedAt.IsZero() || p.ResolvedAt.Before(stale) {
			byEco[p.Name.Ecosystem()] = append(byEco[p.Name.Ecosystem()], p)
			res.Targets++
		}
	}
	if res.Targets == 0 {
		return
	}
	s.logf("依存先リポジトリを調べています（%d 件）…", res.Targets)

	r := &resolve.Resolver{Client: client}
	type outcome struct {
		pkg store.PublicPackage
		res resolve.Result
		err error
	}
	out := make(chan outcome)
	var wg sync.WaitGroup
	for eco, list := range byEco {
		ch := make(chan store.PublicPackage)
		for range resolveWorkers[eco] {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for p := range ch {
					rr, err := r.Resolve(ctx, p.Name)
					out <- outcome{p, rr, err}
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(ch)
			for _, p := range list {
				if ctx.Err() != nil {
					return
				}
				ch <- p
			}
		}()
	}
	go func() { wg.Wait(); close(out) }()

	done := 0
	for o := range out {
		done++
		if done%200 == 0 {
			s.logf("依存先リポジトリ: %d / %d 件", done, res.Targets)
		}
		var le *ratelimit.LimitError
		switch {
		case errors.As(o.err, &le):
			res.Deferred++
			s.addLimited(sum, le.Error())
		case o.err != nil:
			if ctx.Err() == nil {
				res.Failed++
				if len(res.Errors) < 10 {
					res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", o.pkg.Name, o.err))
				}
			}
		default:
			if err := s.Store.SetSourceRepo(ctx, o.pkg.ID, o.res.Repo, o.res.Note); err != nil {
				sum.Errors = append(sum.Errors, err.Error())
				continue
			}
			if o.res.Repo != "" {
				res.Found++
			} else {
				res.NotFound++
			}
		}
	}
	if res.Failed > 0 {
		msg := fmt.Sprintf("依存先リポジトリを %d 件調べられませんでした（次回やり直します）", res.Failed)
		if len(res.Errors) > 0 {
			msg += ": " + res.Errors[0]
		}
		sum.Errors = append(sum.Errors, msg)
	}
}

// checkGlobal は、repo_only の候補がグローバル DB（別のエコシステムを含む）に載っていないかを確かめる。
func (s *Syncer) checkGlobal(ctx context.Context, client *httpc.Client, sum *Summary) {
	c := &advisory.GlobalChecker{Client: client, Store: s.Store, BaseURL: s.GitHubBaseURL, Now: s.now}
	res, err := c.Check(ctx)
	sum.GlobalCheck = res
	if err != nil {
		sum.Errors = append(sum.Errors, err.Error())
		return
	}
	if res.Limited != nil {
		s.addLimited(sum, res.Limited.Error())
	}
	if res.Checked > 0 {
		s.logf("グローバル DB に問い合わせました: %d 件（掲載済み %d 件）", res.Checked, res.Found)
	}
}

// fetchRepoAdvisories は依存先リポジトリの advisory を取得する（設計 §7 の 4）。
func (s *Syncer) fetchRepoAdvisories(ctx context.Context, client *httpc.Client, l *ratelimit.Limiter, sum *Summary, opt Options) {
	f := &advisory.RepoAdvisoryFetcher{
		Client: client, Store: s.Store, BaseURL: s.GitHubBaseURL, Full: opt.Full,
		Log: func(format string, args ...any) { s.logf(format, args...) },
	}
	if st := l.Stopped(httpc.HostGitHubAPI); st != nil {
		s.logf("GitHub API の回数制限のため、依存先リポジトリの advisory の取得を省略します")
	} else {
		s.logf("依存先リポジトリの advisory を取得しています…")
	}
	res, err := f.Fetch(ctx)
	sum.Fetch = res
	if err != nil {
		sum.Errors = append(sum.Errors, err.Error())
		return
	}
	if res.Limited != nil {
		s.addLimited(sum, res.Limited.Error())
	}
	if res.Failed > 0 {
		msg := fmt.Sprintf("依存先リポジトリ %d 件の advisory を取得できませんでした", res.Failed)
		if len(res.Errors) > 0 {
			msg += "（例: " + res.Errors[0] + "）"
		}
		s.logf("警告: %s", msg)
	}
}
