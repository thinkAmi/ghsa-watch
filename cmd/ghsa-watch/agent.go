package main

import (
	"context"
	"fmt"
	"io"

	"github.com/thinkAmi/ghsa-watch/internal/agentout"
	"github.com/thinkAmi/ghsa-watch/internal/store"
)

const agentUsage = `使い方: ghsa-watch agent <summary|list|show> [オプション]

AI エージェント向けの出力です（設計 §13.2）。--format md（既定）か json を選べます。
  summary                 未読数をフォルダ・リポジトリ・種類別に数行で返す
  list [絞り込み]          エントリを 1 件 1 行で返す（--unread、--untriaged、--repo、--folder、--kind、--all、--limit）
  show <entry-id> [--raw] 本文、影響範囲、修正済みバージョン、場所、triage を返す（--raw で advisory の生 JSON も）
`

func cmdAgent(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, agentUsage)
		return usageError{"agent のサブコマンドを指定してください"}
	}
	switch args[0] {
	case "summary":
		return cmdAgentSummary(ctx, args[1:], stdout, stderr)
	case "list":
		return cmdAgentList(ctx, args[1:], stdout, stderr)
	case "show":
		return cmdAgentShow(ctx, args[1:], stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, agentUsage)
		return nil
	}
	fmt.Fprint(stderr, agentUsage)
	return usageError{fmt.Sprintf("不明なサブコマンドです: agent %s", args[0])}
}

const formatHelp = "出力形式（md / json）"

func cmdAgentSummary(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	var format string
	fs := newFlagSet("agent summary", stderr, &c, "agent summary [--format md|json]")
	fs.StringVar(&format, "format", "md", formatHelp)
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	f, err := agentout.ParseFormat(format)
	if err != nil {
		return usageError{err.Error()}
	}
	st, _, err := c.openStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	counts, err := st.RepoCounts(ctx)
	if err != nil {
		return err
	}
	run, err := st.LastSyncRun(ctx)
	if err != nil {
		return err
	}
	return agentout.WriteSummary(stdout, f, agentout.Summary{Repos: counts, LastSync: run})
}

func cmdAgentList(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	var f store.EntryFilter
	var format string
	var all bool
	var limit int
	fs := newFlagSet("agent list", stderr, &c,
		"agent list [--unread] [--untriaged] [--repo <name>] [--folder <name>] [--kind repo_only|global] [--all] [--limit <n>] [--format md|json]")
	fs.BoolVar(&f.UnreadOnly, "unread", false, "未読だけ")
	fs.BoolVar(&f.Untriaged, "untriaged", false, "triage がないもの（未判断）だけ")
	fs.StringVar(&f.Repo, "repo", "", "リポジトリ（表示名か owner/repo）で絞る")
	fs.StringVar(&f.Folder, "folder", "", "フォルダで絞る")
	fs.StringVar(&f.Kind, "kind", "", "種類（repo_only / global）で絞る")
	fs.BoolVar(&all, "all", false, "解消済みと triage 済み（not_affected / wont_fix）も含める")
	fs.IntVar(&limit, "limit", 50, "表示する最大件数（0 なら全件）")
	fs.StringVar(&format, "format", "md", formatHelp)
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	out, err := agentout.ParseFormat(format)
	if err != nil {
		return usageError{err.Error()}
	}
	if f.Kind != "" && f.Kind != "repo_only" && f.Kind != "global" {
		return usageError{"--kind には repo_only か global を指定してください"}
	}
	if limit < 0 {
		return usageError{"--limit は 0 以上を指定してください"}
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
	l := agentout.List{Entries: entries, Total: len(entries), Conditions: filterConditions(f, all)}
	if limit > 0 && len(entries) > limit {
		l.Entries = entries[:limit]
	}
	return agentout.WriteList(stdout, out, l)
}

func filterConditions(f store.EntryFilter, all bool) []string {
	var c []string
	if all {
		c = append(c, "解消済み・triage 済みを含む")
	} else {
		c = append(c, "未対応")
	}
	if f.UnreadOnly {
		c = append(c, "未読のみ")
	}
	if f.Untriaged {
		c = append(c, "未判断のみ")
	}
	if f.Folder != "" {
		c = append(c, "folder="+f.Folder)
	}
	if f.Repo != "" {
		c = append(c, "repo="+f.Repo)
	}
	if f.Kind != "" {
		c = append(c, "kind="+f.Kind)
	}
	return c
}

func cmdAgentShow(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	var format string
	var raw bool
	fs := newFlagSet("agent show", stderr, &c, "agent show <entry-id> [--raw] [--format md|json]")
	fs.BoolVar(&raw, "raw", false, "advisory の生 JSON も出力する")
	fs.StringVar(&format, "format", "md", formatHelp)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	f, err := agentout.ParseFormat(format)
	if err != nil {
		return usageError{err.Error()}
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
	return agentout.WriteShow(stdout, f, d, raw)
}
