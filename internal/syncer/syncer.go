// Package syncer は sync の処理フロー（設計 §7）をまとめる。
// 第1段階では、依存の棚卸し（1）、OSV の取り込み（2）、照合とエントリの更新（5・6）、結果の表示（7）、実行記録（8）を行う。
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
	"syscall"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/advisory"
	"github.com/thinkAmi/ghsa-watch/internal/config"
	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/inventory"
	"github.com/thinkAmi/ghsa-watch/internal/match"
	"github.com/thinkAmi/ghsa-watch/internal/source"
	"github.com/thinkAmi/ghsa-watch/internal/store"
)

// Options は sync のオプション。
type Options struct {
	// Repo は対象を 1 つのリポジトリ（表示名か "owner/repo"）に絞る。
	Repo string
	// DryRun ならエントリを更新せず、変化だけ表示する。
	DryRun bool
	// Full ならキャッシュ（HEAD、ハッシュ、ETag）を無視して取り直す。
	Full bool
	// Offline なら外部と通信しない（path 方式で fetch = false のものだけ棚卸しする）。
	Offline bool
}

// Syncer は sync を実行する。
type Syncer struct {
	Config *config.Config
	Store  *store.Store
	Paths  config.Paths
	Out    io.Writer // 結果
	Log    io.Writer // 進捗
	// NewClient は外部通信用のクライアントを作る（テストで差し替える）。
	NewClient func(token string) *httpc.Client
	// GitHubBaseURL はテスト用。
	GitHubBaseURL string
}

// Summary は sync の結果。
type Summary struct {
	Repos       int
	ReposFailed int
	Manifests   int
	OSV         []advisory.OSVResult
	Match       match.Result
	Requests    int
	Errors      []string
}

func (s *Syncer) logf(format string, args ...any) {
	if s.Log != nil {
		fmt.Fprintf(s.Log, format+"\n", args...)
	}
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
	defer func() {
		if client != nil {
			sum.Requests = client.TotalRequests()
		}
		errs := ""
		if len(sum.Errors) > 0 {
			b, _ := json.Marshal(sum.Errors)
			errs = string(b)
			if result == "ok" {
				result = "partial"
			}
		}
		// ctx が取り消されていても記録は残す。
		_ = s.Store.FinishSyncRun(context.WithoutCancel(ctx), runID, result, sum.Requests, errs)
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

	token := ""
	if !opt.Offline {
		for _, r := range repos {
			if r.SourceType == string(config.SourceGitHub) {
				token, err = source.GitHubToken(ctx)
				if err != nil {
					sum.Errors = append(sum.Errors, err.Error())
					s.logf("警告: %v", err)
				}
				break
			}
		}
	}
	client = s.NewClient(token)

	// 1. 依存の棚卸し
	sum.Repos = len(repos)
	for _, r := range repos {
		n, err := s.inventoryRepo(ctx, client, r, cfgRepos[r.SourceKey], opt)
		sum.Manifests += n
		if err != nil {
			sum.ReposFailed++
			msg := fmt.Sprintf("%s: %v", r.Name, err)
			sum.Errors = append(sum.Errors, msg)
			s.logf("エラー: %s", msg)
		}
		if ctx.Err() != nil {
			result = "error"
			return sum, ctx.Err()
		}
	}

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

	// 5・6. 照合とエントリの更新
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
	return sum, nil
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
		s.Store.SetRepoError(ctx, r.ID, err.Error())
		return 0, err
	}
	if !opt.Full && head.SHA != "" && head.SHA == r.HeadSHA && r.LastError == "" {
		s.logf("%s: 変更なし（%s）", r.Name, short(head.SHA))
		return 0, nil
	}

	all, err := src.List(ctx, head)
	if err != nil {
		s.Store.SetRepoError(ctx, r.ID, err.Error())
		return 0, err
	}
	found, missing := source.FilterLockfiles(all, cr.Manifests)
	if p, ok := src.(*source.Path); ok {
		if found, err = p.HashWorktree(found); err != nil {
			s.Store.SetRepoError(ctx, r.ID, err.Error())
			return 0, err
		}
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
		if m, ok := byPath[lf.Path]; ok && !opt.Full && m.ContentHash == lf.Hash {
			continue
		}
		content, err := src.Read(ctx, lf)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		deps, err := inventory.Parse(ctx, lf.Path, content)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		applyPrivacy(deps, s.Config.Privacy.ExcludePackages)
		eco, _ := inventory.EcosystemOf(lf.Path)
		if err := s.Store.ReplaceManifest(ctx, r.ID, lf.Path, eco, lf.Hash, deps); err != nil {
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

// lock は多重起動を防ぐ。すでに別の sync が動いていればエラーにする。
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
			return nil, fmt.Errorf("別の sync が実行中です（%s）", p)
		}
		return nil, err
	}
	fmt.Fprintf(f, "%d\n", os.Getpid())
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}
