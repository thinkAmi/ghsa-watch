package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/thinkAmi/ghsa-watch/internal/config"
	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/store"
	"github.com/thinkAmi/ghsa-watch/internal/syncer"
)

// common は全コマンド共通のオプション。
type common struct {
	config string
	db     string
}

func newFlagSet(name string, stderr io.Writer, c *common, synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.config, "config", "", "設定ファイルのパス")
	fs.StringVar(&c.db, "db", "", "DB ファイルのパス")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "使い方: ghsa-watch %s\n\nオプション:\n", synopsis)
		fs.PrintDefaults()
	}
	return fs
}

// parseArgs はフラグと位置引数が混ざっていても読めるようにする（例: show 12 --raw）。
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		if args[0] == "--" {
			return append(positional, args[1:]...), nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

func (c common) paths() (config.Paths, error) { return config.ResolvePaths(c.config, c.db) }

func (c common) openStore(ctx context.Context) (*store.Store, config.Paths, error) {
	p, err := c.paths()
	if err != nil {
		return nil, p, err
	}
	st, err := store.Open(ctx, p.DB)
	return st, p, err
}

func cmdInit(_ context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	var force bool
	fs := newFlagSet("init", stderr, &c, "init [--force]")
	fs.BoolVar(&force, "force", false, "既存の設定ファイルを上書きする")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	p, err := c.paths()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p.Config); err == nil && !force {
		return fmt.Errorf("設定ファイルはすでにあります: %s（上書きする場合は --force）", p.Config)
	}
	if err := os.MkdirAll(filepath.Dir(p.Config), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(p.Config, []byte(config.Template), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "設定ファイルを作りました: %s\n", p.Config)
	return nil
}

func cmdPaths(_ context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	fs := newFlagSet("paths", stderr, &c, "paths")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	p, err := c.paths()
	if err != nil {
		return err
	}
	exists := func(path string) string {
		if _, err := os.Stat(path); err == nil {
			return ""
		}
		return "（まだありません）"
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "設定ファイル\t%s%s\t[%s]\n", p.Config, exists(p.Config), p.ConfigSource)
	fmt.Fprintf(tw, "DB\t%s%s\t[%s]\n", p.DB, exists(p.DB), p.DBSource)
	fmt.Fprintf(tw, "キャッシュ\t%s%s\t[%s]\n", p.Cache, exists(p.Cache), p.CacheSource)
	tw.Flush()
	fmt.Fprintf(stdout, "\n上書きの方法: --config / --db、環境変数 %s / %s、%s（すべてを 1 つのディレクトリにまとめる）\n",
		config.EnvConfig, config.EnvDB, config.EnvHome)
	return nil
}

func cmdSync(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	var opt syncer.Options
	fs := newFlagSet("sync", stderr, &c, "sync [--repo <name>] [--dry-run] [--full] [--offline]")
	fs.StringVar(&opt.Repo, "repo", "", "対象のリポジトリ（表示名か owner/repo）")
	fs.BoolVar(&opt.DryRun, "dry-run", false, "エントリを更新せず、変化だけ表示する")
	fs.BoolVar(&opt.Full, "full", false, "キャッシュを無視して取り直す")
	fs.BoolVar(&opt.Offline, "offline", false, "外部と通信しない（手元のデータで照合する）")
	var verbose bool
	fs.BoolVar(&verbose, "verbose", false, "変化をすべて表示する")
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

	s := &syncer.Syncer{
		Config: cfg,
		Store:  st,
		Paths:  p,
		Out:    stdout,
		Log:    stderr,
		NewClient: func(token string) *httpc.Client {
			return httpc.New(httpc.WithGitHubToken(token), httpc.WithCache(st))
		},
	}
	sum, err := s.Run(ctx, opt)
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
	fmt.Fprintf(w, "新着 %d 件、再発 %d 件、解消 %d 件、深刻度↑ %d 件、取り下げ %d 件、更新 %d 件\n",
		m.Count("created"), m.Count("reopened"), m.Count("resolved"), m.Count("severity_up"), m.Count("withdrawn"), m.Count("updated"))
	fmt.Fprintf(w, "リポジトリ %d 件（失敗 %d 件）、解析したロックファイル %d 件、外部へのリクエスト %d 回\n",
		sum.Repos, sum.ReposFailed, sum.Manifests, sum.Requests)
	if len(sum.Errors) > 0 {
		fmt.Fprintln(w, "エラー:")
		for _, e := range sum.Errors {
			fmt.Fprintln(w, "  -", e)
		}
	}
}

func cmdList(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	var f store.EntryFilter
	var all bool
	fs := newFlagSet("list", stderr, &c, "list [--repo <name>] [--folder <name>] [--unread] [--all] [--kind repo_only|global]")
	fs.StringVar(&f.Repo, "repo", "", "リポジトリ（表示名か owner/repo）で絞る")
	fs.StringVar(&f.Folder, "folder", "", "フォルダで絞る")
	fs.BoolVar(&f.UnreadOnly, "unread", false, "未読だけを表示する")
	fs.BoolVar(&all, "all", false, "解消済みと triage 済み（影響なし・対応しない）も表示する")
	fs.StringVar(&f.Kind, "kind", "", "種類（repo_only / global）で絞る")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	if f.Kind != "" && f.Kind != "repo_only" && f.Kind != "global" {
		return usageError{"--kind には repo_only か global を指定してください"}
	}
	f.IncludeResolved, f.IncludeTriaged = all, all

	st, _, err := c.openStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	if f.Repo != "" {
		ok, err := st.RepoExists(ctx, f.Repo)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("リポジトリが見つかりません: %s", f.Repo)
		}
	}
	entries, err := st.ListEntries(ctx, f)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		fmt.Fprintln(stdout, "エントリはありません")
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\tID\tリポジトリ\tパッケージ\t深刻度\t状態\t公開日\tID（advisory）\t概要")
	unread := 0
	for _, e := range entries {
		mark := " "
		if e.Unread {
			mark = "●"
			if e.Status == "open" {
				unread++
			}
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s %s\t%s\t%s\t%s\t%s\t%s\n",
			mark, e.ID, e.RepoName, e.PackageName, e.Versions, e.Severity, stateLabel(e), localDate(e.PublishedAt), e.VulnID, truncate(e.Summary, 60))
	}
	tw.Flush()
	fmt.Fprintf(stdout, "\n%d 件（未対応かつ未読 %d 件）\n", len(entries), unread)
	return nil
}

func stateLabel(e store.EntrySummary) string {
	var labels []string
	if e.Kind == "repo_only" {
		labels = append(labels, "DB未掲載")
	}
	if e.Status == "resolved" {
		labels = append(labels, "解消")
	}
	if e.Withdrawn {
		labels = append(labels, "取り下げ")
	}
	switch e.TriageStatus {
	case "investigating":
		labels = append(labels, "調査中")
	case "affected":
		labels = append(labels, "影響あり")
	case "not_affected":
		labels = append(labels, "影響なし")
	case "wont_fix":
		labels = append(labels, "対応しない")
	}
	if len(labels) == 0 {
		return "未対応"
	}
	return strings.Join(labels, ",")
}

func truncate(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func parseIDs(args []string) ([]int64, error) {
	var ids []int64
	for _, a := range args {
		id, err := strconv.ParseInt(strings.TrimPrefix(a, "#"), 10, 64)
		if err != nil || id <= 0 {
			return nil, usageError{fmt.Sprintf("エントリの ID は正の整数で指定してください: %q", a)}
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func cmdShow(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	var raw bool
	fs := newFlagSet("show", stderr, &c, "show <entry-id> [--raw]")
	fs.BoolVar(&raw, "raw", false, "advisory の生 JSON も表示する")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"エントリの ID を 1 つ指定してください"}
	}
	ids, err := parseIDs(pos)
	if err != nil {
		return err
	}
	st, _, err := c.openStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	d, err := st.GetEntry(ctx, ids[0])
	if err != nil {
		return err
	}

	w := stdout
	fmt.Fprintf(w, "# #%d %s %s（%s）\n\n", d.ID, d.VulnID, d.PackageName, d.RepoName)
	if d.Summary != "" {
		fmt.Fprintf(w, "%s\n\n", d.Summary)
	}
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "- %s: %s\n", k, v)
		}
	}
	row("リポジトリ", d.FolderName+" / "+d.RepoName)
	row("パッケージ", d.Ecosystem+" "+d.PackageName)
	row("深刻度", d.Severity)
	row("状態", stateLabel(d.EntrySummary))
	if d.Unread {
		row("既読", "未読")
	} else {
		row("既読", "既読")
	}
	row("別名", strings.ReplaceAll(d.Aliases, ",", ", "))
	row("影響範囲", d.VulnerableRange)
	row("修正済みバージョン", d.Patched)
	row("公開", localTime(d.PublishedAt))
	row("更新", localTime(d.ModifiedAt))
	row("初めて検出", localTime(d.FirstSeenAt))
	row("解消", localTime(d.ResolvedAt))
	if d.TriageStatus != "" {
		row("triage", d.TriageStatus+" "+d.TriageNote)
	}
	if strings.HasPrefix(d.VulnID, "GHSA-") {
		row("URL", "https://github.com/advisories/"+d.VulnID)
	} else {
		row("URL", "https://osv.dev/vulnerability/"+d.VulnID)
	}

	fmt.Fprintln(w, "\n## 場所")
	for _, l := range d.Locations {
		aff := "該当"
		if !l.Affected {
			aff = "該当しない"
		}
		fmt.Fprintf(w, "- %s: %s %s（%s）\n", l.ManifestPath, d.PackageName, l.Version, aff)
	}
	fmt.Fprintln(w, "\n## イベント")
	for _, ev := range d.Events {
		fmt.Fprintf(w, "- %s [%s] %s\n", localTime(ev.At), eventLabels[ev.Event], ev.Detail)
	}
	if d.Details != "" {
		fmt.Fprintf(w, "\n## 詳細\n\n%s\n", strings.TrimSpace(d.Details))
	}
	if raw {
		fmt.Fprintf(w, "\n## 生 JSON\n\n%s\n", d.RawJSON)
	}
	return nil
}

func cmdRead(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	var unread, all bool
	var f store.EntryFilter
	fs := newFlagSet("read", stderr, &c, "read <entry-id>... [--unread] | read --all [--repo <name>] [--folder <name>]")
	fs.BoolVar(&unread, "unread", false, "未読に戻す")
	fs.BoolVar(&all, "all", false, "未対応の未読をすべて既読にする（--repo / --folder で範囲を絞れる）")
	fs.StringVar(&f.Repo, "repo", "", "--all の範囲をリポジトリに絞る")
	fs.StringVar(&f.Folder, "folder", "", "--all の範囲をフォルダに絞る")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	st, _, err := c.openStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()

	if all {
		if len(pos) > 0 || unread {
			return usageError{"--all は ID や --unread と一緒には使えません"}
		}
		if f.Repo != "" {
			ok, err := st.RepoExists(ctx, f.Repo)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("リポジトリが見つかりません: %s", f.Repo)
			}
		}
		n, err := st.MarkAllRead(ctx, f)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%d 件を既読にしました\n", n)
		return nil
	}
	if f.Repo != "" || f.Folder != "" {
		return usageError{"--repo と --folder は --all と一緒に使います"}
	}
	if len(pos) == 0 {
		return usageError{"エントリの ID を指定してください"}
	}
	ids, err := parseIDs(pos)
	if err != nil {
		return err
	}
	if err := st.MarkRead(ctx, ids, unread); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return err
		}
		return err
	}
	state := "既読"
	if unread {
		state = "未読"
	}
	fmt.Fprintf(stdout, "%d 件を%sにしました\n", len(ids), state)
	return nil
}

// localTime は DB の時刻（UTC、RFC 3339）を、ローカル時刻の "2006-01-02 15:04" にする。
// 読めない値はそのまま返す。
func localTime(s string) string {
	return formatLocal(s, "2006-01-02 15:04")
}

// localDate は DB の時刻を、ローカル時刻の日付 "2006-01-02" にする。空なら "-"。
func localDate(s string) string {
	if s == "" {
		return "-"
	}
	return formatLocal(s, "2006-01-02")
}

func formatLocal(s, layout string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.Local().Format(layout)
}
