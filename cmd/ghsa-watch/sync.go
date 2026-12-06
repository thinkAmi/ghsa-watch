package main

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/config"
	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/ratelimit"
	"github.com/thinkAmi/ghsa-watch/internal/store"
	"github.com/thinkAmi/ghsa-watch/internal/syncer"
)

// syncCommand は sync と、その一部だけを実行する inventory / fetch / match の定義（設計 §7.2）。
type syncCommand struct {
	name     string
	phases   syncer.Phase
	synopsis string
}

var syncCommands = map[string]syncCommand{
	"sync":      {"sync", syncer.PhaseAll, "sync [--repo <name>] [--dry-run] [--full] [--offline] [--verbose]"},
	"inventory": {"inventory", syncer.PhaseInventory, "inventory [--repo <name>] [--full] [--offline]"},
	"fetch":     {"fetch", syncer.PhaseFetch, "fetch [--full] [--offline]"},
	"match":     {"match", syncer.PhaseMatch, "match [--repo <name>] [--dry-run] [--verbose]"},
}

func cmdSyncLike(ctx context.Context, sc syncCommand, args []string, stdout, stderr io.Writer) error {
	var c common
	opt := syncer.Options{Phases: sc.phases, Command: sc.name}
	var verbose bool
	fs := newFlagSet(sc.name, stderr, &c, sc.synopsis)
	if sc.phases&(syncer.PhaseInventory|syncer.PhaseMatch) != 0 {
		fs.StringVar(&opt.Repo, "repo", "", "対象のリポジトリ（表示名か owner/repo）")
	}
	if sc.phases&syncer.PhaseMatch != 0 {
		fs.BoolVar(&opt.DryRun, "dry-run", false, "エントリを更新せず、変化だけ表示する")
		fs.BoolVar(&verbose, "verbose", false, "変化をすべて表示する")
	}
	if sc.phases != syncer.PhaseMatch {
		fs.BoolVar(&opt.Full, "full", false, "キャッシュを無視して取り直す")
		fs.BoolVar(&opt.Offline, "offline", false, "外部と通信しない（手元のデータで照合する）")
	} else {
		opt.Offline = true
	}
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	p, err := c.paths()
	if err != nil {
		return err
	}
	cfg, err := config.Load(p.Config)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, p.DB)
	if err != nil {
		return err
	}
	defer st.Close()

	sum, err := newSyncer(cfg, st, p, stdout, stderr).Run(ctx, opt)
	if sum != nil {
		printSyncSummary(ctx, stdout, st, sum, opt, verbose)
	}
	if err != nil {
		return err
	}
	if len(sum.Errors) > 0 {
		return fmt.Errorf("一部の処理でエラーがありました（%d 件）", len(sum.Errors))
	}
	return nil
}

// newSyncer は sync を実行する Syncer を作る。CLI の sync と serve の同期ボタンで共通。
func newSyncer(cfg *config.Config, st *store.Store, p config.Paths, out, log io.Writer) *syncer.Syncer {
	return &syncer.Syncer{
		Config: cfg,
		Store:  st,
		Paths:  p,
		Out:    out,
		Log:    log,
		NewClient: func(token string, l *ratelimit.Limiter) *httpc.Client {
			return httpc.New(httpc.WithGitHubToken(token), httpc.WithCache(st), httpc.WithLimiter(l))
		},
	}
}

var eventLabels = map[string]string{
	"created":     "新着",
	"promoted":    "DB 掲載",
	"reopened":    "再発",
	"severity_up": "深刻度↑",
	"withdrawn":   "取り下げ",
	"resolved":    "解消",
	"updated":     "更新",
}

const maxChangeLines = 30

func printSyncSummary(ctx context.Context, w io.Writer, st *store.Store, sum *syncer.Summary, opt syncer.Options, verbose bool) {
	has := func(p syncer.Phase) bool { return opt.Phases == 0 || opt.Phases&p != 0 }
	repos, _ := st.Repos(ctx)
	names := map[int64]string{}
	for _, r := range repos {
		names[r.ID] = r.Name
	}
	m := sum.Match
	fmt.Fprintln(w)
	if opt.DryRun {
		fmt.Fprintln(w, "（ドライラン: エントリは更新していません）")
	}
	if len(m.Changes) > 0 {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for i, ch := range m.Changes {
			if i >= maxChangeLines && !verbose {
				fmt.Fprintf(tw, "…ほか %d 件（すべて表示するには --verbose。一覧は ghsa-watch list）\n", len(m.Changes)-i)
				break
			}
			id := fmt.Sprintf("#%d", ch.EntryID)
			if opt.DryRun && ch.Event == "created" {
				id = "-"
			}
			fmt.Fprintf(tw, "[%s]\t%s\t%s\t%s\t%s\n", eventLabels[ch.Event], id, names[ch.RepoID], ch.VulnID, ch.Detail)
		}
		tw.Flush()
		fmt.Fprintln(w)
	}
	if has(syncer.PhaseMatch) {
		fmt.Fprintf(w, "新着 %d 件、DB 掲載 %d 件、再発 %d 件、解消 %d 件、深刻度↑ %d 件、取り下げ %d 件、更新 %d 件\n",
			m.Count("created"), m.Count("promoted"), m.Count("reopened"), m.Count("resolved"), m.Count("severity_up"), m.Count("withdrawn"), m.Count("updated"))
	}
	if has(syncer.PhaseInventory) {
		fmt.Fprintf(w, "リポジトリ %d 件（失敗 %d 件）、解析したロックファイル %d 件\n", sum.Repos, sum.ReposFailed, sum.Manifests)
	}
	if has(syncer.PhaseFetch) {
		if sum.FetchSkipped != "" {
			fmt.Fprintf(w, "依存先リポジトリ: %sのため取得を省略しました\n", sum.FetchSkipped)
		} else {
			r := sum.Resolve
			fmt.Fprintf(w, "依存先リポジトリの特定: 対象 %d 件のうち %d 件を調べ、特定 %d 件、特定できず %d 件", r.Public, r.Targets, r.Found, r.NotFound)
			if r.Deferred+r.Failed > 0 {
				fmt.Fprintf(w, "、次回へ %d 件", r.Deferred+r.Failed)
			}
			fmt.Fprintln(w)
			f := sum.Fetch
			fmt.Fprintf(w, "リポジトリ advisory: %d 件中 %d 件を取得（200: %d、304: %d、失敗: %d）、未処理 %d 件\n",
				f.Queue, f.Fetched+f.NotModified+f.Failed, f.Fetched, f.NotModified, f.Failed, f.Pending)
			if g := sum.GlobalCheck; g.Checked > 0 {
				fmt.Fprintf(w, "グローバル DB への確認: %d 件（別のエコシステムなどで掲載済み %d 件）\n", g.Checked, g.Found)
			}
		}
	}
	if has(syncer.PhaseFetch) || has(syncer.PhaseMatch) {
		fmt.Fprintf(w, "自分の依存に関係するリポジトリ advisory: %d 件（グローバル DB 未掲載 %d 件）\n", sum.Rebuild.Advisories, sum.Rebuild.RepoOnly)
	}
	printRequests(w, sum)
	if len(sum.Limited) > 0 {
		fmt.Fprintln(w, "回数制限のため取得を打ち切りました（残りは次回の sync で続きから処理します）:")
		for _, l := range sum.Limited {
			fmt.Fprintln(w, "  -", l)
		}
	}
	if len(sum.Errors) > 0 {
		fmt.Fprintln(w, "エラー:")
		for _, e := range sum.Errors {
			fmt.Fprintln(w, "  -", e)
		}
	}
}

func printRequests(w io.Writer, sum *syncer.Summary) {
	if sum.Requests == 0 {
		fmt.Fprintln(w, "外部へのリクエスト 0 回")
		return
	}
	hosts := make([]string, 0, len(sum.RequestsByHost))
	for h := range sum.RequestsByHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	var parts []string
	for _, h := range hosts {
		part := fmt.Sprintf("%s %d", h, sum.RequestsByHost[h])
		if n := sum.NotModifiedByHost[h]; n > 0 {
			part += fmt.Sprintf("（304: %d）", n)
		}
		parts = append(parts, part)
	}
	fmt.Fprintf(w, "外部へのリクエスト %d 回: %s\n", sum.Requests, strings.Join(parts, "、"))
	g := sum.GitHub
	if g.Consumed+g.NotModified > 0 || g.State.Known {
		line := fmt.Sprintf("GitHub API: 消費 %d 回、304（消費なし）%d 回", g.Consumed, g.NotModified)
		if g.State.Known {
			line += fmt.Sprintf("、残り %d / %d（予備 %d）", g.State.Remaining, g.State.Limit, g.Reserve)
		}
		fmt.Fprintln(w, line)
	}
}

func cmdStatus(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	var unresolved, errs bool
	fs := newFlagSet("status", stderr, &c, "status [--unresolved] [--errors]")
	fs.BoolVar(&unresolved, "unresolved", false, "依存先リポジトリを特定できていない（未調査の）パッケージを一覧する")
	fs.BoolVar(&errs, "errors", false, "advisory を取得できなかった依存先リポジトリを一覧する")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	p, err := c.paths()
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, p.DB)
	if err != nil {
		return err
	}
	defer st.Close()
	reserve := config.DefaultReserve
	var excludes []string
	if cfg, err := config.Load(p.Config); err == nil {
		reserve = cfg.GitHub.Reserve
		excludes = cfg.Privacy.ExcludePackages
	}
	now := time.Now()

	states, err := st.LoadRateLimits(ctx)
	if err != nil {
		return err
	}
	byHost := map[string]ratelimit.State{}
	for _, s := range states {
		byHost[s.Host] = s
	}
	w := stdout
	gh, ok := byHost[httpc.HostGitHubAPI]
	switch {
	case !ok:
		fmt.Fprintln(w, "GitHub API: まだ確認していません（sync で確認します）")
	default:
		line := "GitHub API: "
		if gh.Known && now.Before(gh.ResetAt) {
			line += fmt.Sprintf("残り %d / %d（予備 %d）", gh.Remaining, gh.Limit, reserve)
		} else {
			line += fmt.Sprintf("残り回数はリセット済み（予備 %d）", reserve)
		}
		if !gh.ResetAt.IsZero() && now.Before(gh.ResetAt) {
			line += fmt.Sprintf("  リセット %s（あと %s）", gh.ResetAt.Local().Format("15:04"), untilText(gh.ResetAt.Sub(now)))
		}
		if gh.Blocked(now) {
			line += fmt.Sprintf("  制限中（%s まで。%s）", gh.BlockedUntil.Local().Format("15:04"), gh.Reason)
		}
		fmt.Fprintln(w, line)
	}
	for _, h := range []string{httpc.HostRubyGems, httpc.HostNPMRegistry, httpc.HostDepsDev} {
		if s, ok := byHost[h]; ok && s.Blocked(now) {
			fmt.Fprintf(w, "%s: 制限中（%s まで。%s）\n", h, s.BlockedUntil.Local().Format("15:04"), s.Reason)
		}
	}

	qs, err := st.FetchQueueStats(ctx)
	if err != nil {
		return err
	}
	line := fmt.Sprintf("未処理の依存先リポジトリ: %d 件（全 %d 件", qs.Pending, qs.Total)
	if qs.WithStatus > 0 {
		line += fmt.Sprintf("、前回 304 の割合 %d%%", qs.NotModified*100/qs.WithStatus)
	}
	if qs.Failed > 0 {
		line += fmt.Sprintf("、取得できなかったもの %d 件", qs.Failed)
	}
	fmt.Fprintln(w, line+"）")

	rs, list, err := st.SourceRepoStats(ctx, excludes)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "依存先リポジトリ: 特定 %d 件、未調査 %d 件（特定できず %d 件、まだ調べていない %d 件）\n",
		rs.Found, rs.NotFound+rs.Unchecked, rs.NotFound, rs.Unchecked)

	var repoOnly int
	st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM entries WHERE kind = 'repo_only' AND status = 'open'`).Scan(&repoOnly)
	fmt.Fprintf(w, "グローバル DB 未掲載（repo_only）の未対応エントリ: %d 件\n", repoOnly)

	run, err := st.LastSyncRun(ctx)
	if err != nil {
		return err
	}
	if run == nil {
		fmt.Fprintln(w, "最終 sync: まだ実行していません")
	} else {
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
		line := "最終 sync: " + localTime(run.StartedAt)
		if len(notes) > 0 {
			line += "（" + strings.Join(notes, "、") + "）"
		}
		fmt.Fprintln(w, line)
		if run.Limited != "" {
			fmt.Fprintln(w, "  ", run.Limited)
		}
	}

	if unresolved {
		fmt.Fprintln(w, "\n## 依存先リポジトリを特定できていないパッケージ")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, u := range list {
			note := u.Note
			if note == "" {
				note = "まだ調べていない"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", u.Ecosystem, u.Name, note)
		}
		tw.Flush()
	}
	if errs {
		fes, err := st.FetchErrors(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintln(w, "\n## advisory を取得できなかった依存先リポジトリ")
		for _, fe := range fes {
			fmt.Fprintf(w, "%s\t%s\n", fe.Repo, fe.Error)
		}
	}
	return nil
}

func untilText(d time.Duration) string {
	if d < time.Minute {
		return "1 分未満"
	}
	m := int(d.Round(time.Minute).Minutes())
	if m < 60 {
		return fmt.Sprintf("%d 分", m)
	}
	return fmt.Sprintf("%d 時間 %d 分", m/60, m%60)
}
