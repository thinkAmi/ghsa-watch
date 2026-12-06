// Package syncer は sync の処理フロー（設計 §7）をまとめる。
//
//  0. 準備（多重起動の防止、設定の反映、トークン、GET /rate_limit での確認）
//  1. 依存の棚卸し
//  2. グローバル DB（OSV）の更新
//  3. 依存先リポジトリの特定
//  4. リポジトリ advisory の取得（と、取得済みの内容からの repo_only の判定）
//     5・6. 照合とエントリの更新
//     7・8. 結果の表示と実行記録
package syncer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/advisory"
	"github.com/thinkAmi/ghsa-watch/internal/config"
	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/inventory"
	"github.com/thinkAmi/ghsa-watch/internal/match"
	"github.com/thinkAmi/ghsa-watch/internal/ratelimit"
	"github.com/thinkAmi/ghsa-watch/internal/source"
	"github.com/thinkAmi/ghsa-watch/internal/store"
)

// Phase は sync のうち実行する処理（設計 §7.2）。
type Phase int

const (
	// PhaseInventory は 1（依存の棚卸し）。
	PhaseInventory Phase = 1 << iota
	// PhaseFetch は 2〜4（脆弱性データと依存先リポジトリの取得）。
	PhaseFetch
	// PhaseMatch は 5・6（照合とエントリの更新）。通信しない。
	PhaseMatch

	PhaseAll = PhaseInventory | PhaseFetch | PhaseMatch
)

// Options は sync のオプション。
type Options struct {
	// Repo は対象を 1 つのリポジトリ（表示名か "owner/repo"）に絞る。
	// 絞るのは棚卸しと照合だけで、脆弱性データの取得（2〜4）はすべてのリポジトリで共通。
	Repo string
	// DryRun ならエントリを更新せず、変化だけ表示する。
	DryRun bool
	// Full ならキャッシュ（HEAD、ハッシュ、ETag、依存先リポジトリ）を無視して取り直す。
	Full bool
	// Offline なら外部と通信しない（path 方式で fetch = false のものだけ棚卸しする）。
	Offline bool
	// Phases は実行する処理。0 ならすべて。
	Phases Phase
	// Command は実行記録に残すコマンド名（sync、inventory、fetch、match）。
	Command string
}

func (o Options) has(p Phase) bool { return o.Phases == 0 || o.Phases&p != 0 }

// Syncer は sync を実行する。
type Syncer struct {
	Config *config.Config
	Store  *store.Store
	Paths  config.Paths
	Out    io.Writer // 結果
	Log    io.Writer // 進捗
	// NewClient は外部通信用のクライアントを作る（テストで差し替える）。
	NewClient func(token string, limiter *ratelimit.Limiter) *httpc.Client
	// GitHubBaseURL はテスト用。
	GitHubBaseURL string
	// Now は現在時刻（テスト用）。
	Now func() time.Time

	// logMu は Log への書き込みを直列にする。advisory の取得は並列で行い、
	// 各 goroutine が logf を呼ぶため。
	logMu sync.Mutex
}

// Summary は sync の結果。
type Summary struct {
	Repos       int
	ReposFailed int
	Manifests   int
	OSV         []advisory.OSVResult
	Resolve     ResolveResult
	Fetch       advisory.FetchResult
	Rebuild     advisory.RebuildResult
	GlobalCheck advisory.GlobalCheckResult
	Match       match.Result
	GitHub      GitHubUsage
	// Requests は外部へのリクエスト数の合計。
	Requests int
	// RequestsByHost と NotModifiedByHost は接続先ごとのリクエスト数と 304 の数。
	RequestsByHost    map[string]int
	NotModifiedByHost map[string]int
	// Limited は回数制限で取得を打ち切った（省略した）理由。
	Limited []string
	Errors  []string
	// FetchSkipped は 3・4 を実行しなかった理由（オフラインなど）。
	FetchSkipped string
}

// GitHubUsage は GitHub API の使用状況。
type GitHubUsage struct {
	// Consumed は回数制限を消費したリクエスト数、NotModified は 304（消費しない）の数。
	Consumed    int
	NotModified int
	State       ratelimit.State
	Reserve     int
}

func (s *Syncer) logf(format string, args ...any) {
	if s.Log != nil {
		s.logMu.Lock()
		defer s.logMu.Unlock()
		fmt.Fprintf(s.Log, format+"\n", args...)
	}
}

func (s *Syncer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Syncer) addLimited(sum *Summary, msg string) {
	for _, m := range sum.Limited {
		if m == msg {
			return
		}
	}
	sum.Limited = append(sum.Limited, msg)
}

// Run は sync を 1 回実行する。
func (s *Syncer) Run(ctx context.Context, opt Options) (*Summary, error) {
	unlock, err := lock(s.Paths.LockFile())
	if err != nil {
		return nil, err
	}
	defer unlock()

	runID, err := s.Store.StartSyncRun(ctx)
	if err != nil {
		return nil, err
	}
	sum := &Summary{}
	result := "ok"
	var client *httpc.Client
	limiter := ratelimit.New()
	limiter.Now = s.now
	defer func() {
		// ctx が取り消されていても記録は残す。
		bg := context.WithoutCancel(ctx)
		if client != nil {
			sum.Requests = client.TotalRequests()
			sum.RequestsByHost = client.Requests()
			sum.NotModifiedByHost = client.NotModified()
		}
		sum.GitHub = GitHubUsage{
			Consumed:    limiter.Consumed(httpc.HostGitHubAPI),
			NotModified: limiter.NotModified(httpc.HostGitHubAPI),
			State:       limiter.State(httpc.HostGitHubAPI),
			Reserve:     limiter.Reserve(httpc.HostGitHubAPI),
		}
		if err := limiter.Save(bg, s.Store); err != nil {
			sum.Errors = append(sum.Errors, "回数制限の状態を保存できません: "+err.Error())
		}
		errs := ""
		if len(sum.Errors) > 0 {
			b, _ := json.Marshal(sum.Errors)
			errs = string(b)
			if result == "ok" {
				result = "partial"
			}
		}
		rec := store.SyncRunRecord{
			Command: opt.Command, Result: result, Requests: sum.Requests, ErrorsJSON: errs,
			Limited: strings.Join(sum.Limited, "; "),
		}
		for _, n := range sum.NotModifiedByHost {
			rec.NotModified += n
		}
		if len(sum.RequestsByHost) > 0 {
			b, _ := json.Marshal(sum.RequestsByHost)
			rec.RequestsJSON = string(b)
		}
		if opt.has(PhaseFetch) && sum.FetchSkipped == "" {
			p := sum.Fetch.Pending
			rec.Pending = &p
		}
		_ = s.Store.FinishSyncRun(bg, runID, rec)
	}()

	// 0. 準備: 設定を DB に反映する
	removed, err := s.Store.ApplyConfig(ctx, s.Config)
	if err != nil {
		result = "error"
		return nil, err
	}
	for _, name := range removed {
		s.logf("設定ファイルから消えたため削除しました: %s", name)
	}
	repos, err := s.Store.Repos(ctx)
	if err != nil {
		result = "error"
		return nil, err
	}
	if opt.Repo != "" {
		var filtered []store.Repo
		for _, r := range repos {
			if r.Name == opt.Repo || strings.EqualFold(r.FullName(), opt.Repo) {
				filtered = append(filtered, r)
			}
		}
		if len(filtered) == 0 {
			result = "error"
			return nil, fmt.Errorf("設定ファイルにないリポジトリです: %s", opt.Repo)
		}
		repos = filtered
	}
	cfgRepos := map[string]config.Repo{}
	for _, f := range s.Config.Folders {
		for _, r := range f.Repos {
			cfgRepos[r.Key()] = r
		}
	}

	// 回数制限の状態を読み、GitHub を使う見込みがあれば GET /rate_limit で残り回数を確かめる。
	if err := limiter.Load(ctx, s.Store); err != nil {
		result = "error"
		return nil, err
	}
	githubRepos := 0
	if opt.has(PhaseInventory) {
		for _, r := range repos {
			if r.SourceType == string(config.SourceGitHub) {
				githubRepos++
			}
		}
	}
	useNetwork := !opt.Offline && (githubRepos > 0 || opt.has(PhaseFetch))
	token := ""
	if useNetwork && (githubRepos > 0 || opt.has(PhaseFetch)) {
		token, err = source.GitHubToken(ctx)
		if err != nil {
			sum.Errors = append(sum.Errors, err.Error())
			s.logf("警告: %v", err)
		}
	}
	s.configureLimiter(limiter, token)
	client = s.NewClient(token, limiter)
	if useNetwork {
		s.preflight(ctx, client, limiter, sum, githubRepos, opt)
	}

	// 1. 依存の棚卸し
	if opt.has(PhaseInventory) {
		sum.Repos = len(repos)
		for _, r := range repos {
			n, err := s.inventoryRepo(ctx, client, r, cfgRepos[r.SourceKey], opt)
			sum.Manifests += n
			if err != nil {
				var le *ratelimit.LimitError
				if errors.As(err, &le) {
					s.addLimited(sum, le.Error())
					s.logf("%s: GitHub API の回数制限のため、棚卸しを省略しました", r.Name)
				} else {
					sum.ReposFailed++
					msg := fmt.Sprintf("%s: %v", r.Name, err)
					sum.Errors = append(sum.Errors, msg)
					s.logf("エラー: %s", msg)
				}
			}
			if ctx.Err() != nil {
				result = "error"
				return sum, ctx.Err()
			}
		}
	}

	if opt.has(PhaseFetch) {
		// 2. グローバル DB（OSV）の更新
		im := &advisory.OSVImporter{Client: client, Store: s.Store, CacheDir: s.Paths.OSVCacheDir(), Offline: opt.Offline}
		for _, eco := range []string{inventory.EcosystemRubyGems, inventory.EcosystemNPM} {
			s.logf("OSV %s を確認しています…", eco)
			started := time.Now()
			res, err := im.Import(ctx, eco, opt.Full)
			if err != nil {
				sum.Errors = append(sum.Errors, err.Error())
				s.logf("エラー: %v", err)
				continue
			}
			if res.Warning != "" {
				sum.Errors = append(sum.Errors, res.Warning)
				s.logf("警告: %s", res.Warning)
			}
			if res.Scanned {
				s.logf("OSV %s: パッケージ %d 件を照合し、advisory %d 件を取り込みました（%s）", eco, res.Packages, res.Advisories, time.Since(started).Round(time.Millisecond))
			}
			sum.OSV = append(sum.OSV, res)
		}
		if ctx.Err() != nil {
			result = "error"
			return sum, ctx.Err()
		}

		if opt.Offline {
			sum.FetchSkipped = "オフライン"
		} else {
			// 3. 依存先リポジトリの特定
			s.resolvePackages(ctx, client, sum, opt)
			if ctx.Err() != nil {
				result = "error"
				return sum, ctx.Err()
			}
			// 4. リポジトリ advisory の取得
			s.fetchRepoAdvisories(ctx, client, limiter, sum, opt)
			if ctx.Err() != nil {
				result = "error"
				return sum, ctx.Err()
			}
			// all.zip に見つからなかった GHSA が、グローバル DB の別のエコシステムに載っていないかを確かめる。
			// 候補を新しく取得した内容から選ぶため、先に入れ直す。
			if _, err := advisory.RebuildRepoAdvisories(ctx, s.Store, s.Paths.OSVCacheDir()); err != nil {
				result = "error"
				sum.Errors = append(sum.Errors, err.Error())
				return sum, err
			}
			s.checkGlobal(ctx, client, sum)
		}
	}

	if opt.has(PhaseFetch) || opt.has(PhaseMatch) {
		// 取得済みのリポジトリ advisory から、自分の依存に関係するものを入れ直し、repo_only を判定する。
		rb, err := advisory.RebuildRepoAdvisories(ctx, s.Store, s.Paths.OSVCacheDir())
		if err != nil {
			result = "error"
			sum.Errors = append(sum.Errors, err.Error())
			return sum, err
		}
		if rb.Warning != "" {
			sum.Errors = append(sum.Errors, rb.Warning)
			s.logf("警告: %s", rb.Warning)
		}
		sum.Rebuild = rb
	}

	// 5・6. 照合とエントリの更新
	if opt.has(PhaseMatch) {
		var repoIDs []int64
		if opt.Repo != "" {
			for _, r := range repos {
				repoIDs = append(repoIDs, r.ID)
			}
		}
		mres, err := match.Run(ctx, s.Store, repoIDs, opt.DryRun)
		if err != nil {
			result = "error"
			sum.Errors = append(sum.Errors, err.Error())
			return sum, err
		}
		sum.Match = mres
	}
	return sum, nil
}

// repoError はリポジトリ単位のエラーを記録する。回数制限で止まった場合は記録しない（次回にそのまま続ける）。
func (s *Syncer) repoError(ctx context.Context, r store.Repo, err error) {
	if errors.Is(err, ratelimit.ErrLimited) || ctx.Err() != nil {
		return
	}
	s.Store.SetRepoError(ctx, r.ID, err.Error())
}

func (s *Syncer) newSource(client *httpc.Client, r store.Repo) source.Source {
	if r.SourceType == string(config.SourceGitHub) {
		return &source.GitHub{Client: client, Owner: r.GitHubOwner, Repo: r.GitHubRepo, BaseURL: s.GitHubBaseURL}
	}
	return &source.Path{Dir: r.LocalPath, Ref: r.Ref, Fetch: r.Fetch}
}

// inventoryRepo は 1 リポジトリの棚卸しをする。解析し直したマニフェストの数を返す。
func (s *Syncer) inventoryRepo(ctx context.Context, client *httpc.Client, r store.Repo, cr config.Repo, opt Options) (int, error) {
	if opt.Offline && (r.SourceType == string(config.SourceGitHub) || r.Fetch) {
		s.logf("%s: オフラインのため棚卸しを省略します", r.Name)
		return 0, nil
	}
	src := s.newSource(client, r)
	head, err := src.Head(ctx)
	if err != nil {
		s.repoError(ctx, r, err)
		return 0, err
	}
	if !opt.Full && head.SHA != "" && head.SHA == r.HeadSHA && r.LastError == "" {
		s.logf("%s: 変更なし（%s）", r.Name, short(head.SHA))
		return 0, nil
	}

	all, err := src.List(ctx, head)
	if err != nil {
		s.repoError(ctx, r, err)
		return 0, err
	}
	found, missing := source.FilterLockfiles(all, cr.Manifests)
	if p, ok := src.(*source.Path); ok {
		if found, err = p.HashWorktree(found); err != nil {
			s.repoError(ctx, r, err)
			return 0, err
		}
	}

	// pnpm と yarn berry では、公開判定のために .npmrc と .yarnrc.yml も読む。
	// これらが変わったときも解析し直すよう、ハッシュに含める。
	configs, err := registryConfigs(src, all, found)
	if err != nil {
		s.repoError(ctx, r, err)
		return 0, err
	}

	existing, err := s.Store.Manifests(ctx, r.ID)
	if err != nil {
		return 0, err
	}
	byPath := map[string]store.Manifest{}
	for _, m := range existing {
		byPath[m.Path] = m
	}

	var errs []string
	for _, m := range missing {
		errs = append(errs, "ロックファイルが見つかりません: "+m)
	}
	parsed := 0
	seen := map[string]bool{}
	for _, lf := range found {
		seen[lf.Path] = true
		hash := combinedHash(lf, configs[lf.Path])
		if m, ok := byPath[lf.Path]; ok && !opt.Full && m.ContentHash == hash {
			continue
		}
		content, err := src.Read(ctx, lf)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		var rc *inventory.RegistryConfig
		if cfs := configs[lf.Path]; len(cfs) > 0 {
			rc = inventory.NewRegistryConfig()
			for _, cf := range cfs {
				b, err := src.Read(ctx, cf)
				if err != nil {
					errs = append(errs, err.Error())
					rc = nil
					break
				}
				rc.AddFile(cf.Path, b)
			}
			if rc == nil {
				continue
			}
		}
		deps, err := inventory.Parse(ctx, lf.Path, content, rc)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		applyPrivacy(deps, s.Config.Privacy.ExcludePackages)
		eco, _ := inventory.EcosystemOf(lf.Path)
		if err := s.Store.ReplaceManifest(ctx, r.ID, lf.Path, eco, hash, deps); err != nil {
			return parsed, err
		}
		parsed++
		s.logf("%s: %s を解析しました（%d 件）", r.Name, lf.Path, len(deps))
	}
	for _, m := range existing {
		if !seen[m.Path] {
			if err := s.Store.DeleteManifest(ctx, m.ID); err != nil {
				return parsed, err
			}
			s.logf("%s: %s がなくなりました", r.Name, m.Path)
		}
	}
	if len(found) == 0 && len(missing) == 0 {
		s.logf("%s: ロックファイルが見つかりません", r.Name)
	}

	if len(errs) > 0 {
		msg := strings.Join(errs, "; ")
		// HEAD を記録しないことで、次回に読み直す。
		if err := s.Store.UpdateRepoState(ctx, r.ID, head.DefaultBranch, "", msg); err != nil {
			return parsed, err
		}
		return parsed, errors.New(msg)
	}
	return parsed, s.Store.UpdateRepoState(ctx, r.ID, head.DefaultBranch, head.SHA, "")
}

// registryConfigs は pnpm-lock.yaml と yarn.lock ごとに、読む設定ファイル（.npmrc、.yarnrc.yml）を返す。
// path 方式の作業ツリーでは、.gitignore で除外された設定ファイルも読む。
func registryConfigs(src source.Source, all, found []source.Lockfile) (map[string][]source.Lockfile, error) {
	byPath := map[string]source.Lockfile{}
	for _, lf := range all {
		byPath[lf.Path] = lf
	}
	p, isPath := src.(*source.Path)
	worktree := isPath && p.Ref == ""
	out := map[string][]source.Lockfile{}
	for _, lf := range found {
		for _, cp := range inventory.RegistryConfigFiles(lf.Path) {
			if worktree {
				hashed, err := p.HashWorktree([]source.Lockfile{{Path: cp}})
				if err != nil {
					return nil, err
				}
				out[lf.Path] = append(out[lf.Path], hashed...)
				continue
			}
			if cf, ok := byPath[cp]; ok {
				out[lf.Path] = append(out[lf.Path], cf)
			}
		}
	}
	return out, nil
}

// combinedHash はロックファイルと設定ファイルのハッシュをまとめる。設定ファイルがなければロックファイルのハッシュのまま。
func combinedHash(lf source.Lockfile, configs []source.Lockfile) string {
	h := lf.Hash
	for _, c := range configs {
		h += "\n" + c.Path + ":" + c.Hash
	}
	return h
}

// applyPrivacy は privacy.exclude_packages に一致するパッケージを、公開パッケージとして扱わないようにする。
func applyPrivacy(deps []inventory.Dep, patterns []string) {
	if len(patterns) == 0 {
		return
	}
	for i := range deps {
		for _, p := range patterns {
			if ok, _ := path.Match(p, deps[i].Name); ok {
				deps[i].IsPublic = false
				break
			}
		}
	}
}

func short(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

// ErrLocked は、別の sync（CLI か serve）が実行中であることを表す。
var ErrLocked = errors.New("別の sync が実行中です")

// lock は多重起動を防ぐ。すでに別の sync が動いていれば ErrLocked を返す。
func lock(p string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w（%s）", ErrLocked, p)
		}
		return nil, err
	}
	f.Truncate(0)
	fmt.Fprintf(f, "%d\n", os.Getpid())
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// Running は、ロックファイル p を使う sync が実行中かを返す（serve の画面で「実行中」と出すため）。
// ロックを取れるか試し、取れたらすぐに外す。ロックファイルがまだなければ実行中ではない。
func Running(p string) bool {
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.Is(err, syscall.EWOULDBLOCK)
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}
