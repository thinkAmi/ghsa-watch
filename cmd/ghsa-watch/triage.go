package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/thinkAmi/ghsa-watch/internal/store"
)

const triageUsage = `使い方: ghsa-watch triage <set|clear> <entry-id> [オプション]

エントリごとに、影響の判断を記録します（設計 §8.4）。結果は画面（serve）からも確認できます。
  set <entry-id> --status <状態> [--note "..."] [--by human|agent]
      状態: investigating（調査中）、affected（影響あり）、not_affected（影響なし）、wont_fix（対応しない）
      --note を省略すると、記録済みのメモをそのまま残す。--by の既定は human
  clear <entry-id>
      triage を消して「なし（未判断）」に戻す
`

func cmdTriage(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, triageUsage)
		return usageError{"triage のサブコマンドを指定してください"}
	}
	switch args[0] {
	case "set":
		return cmdTriageSet(ctx, args[1:], stdout, stderr)
	case "clear":
		return cmdTriageClear(ctx, args[1:], stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, triageUsage)
		return nil
	}
	fmt.Fprint(stderr, triageUsage)
	return usageError{fmt.Sprintf("不明なサブコマンドです: triage %s", args[0])}
}

func cmdTriageSet(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	var status, note, by string
	fs := newFlagSet("triage set", stderr, &c, "triage set <entry-id> --status <状態> [--note \"...\"] [--by human|agent]")
	fs.StringVar(&status, "status", "", "状態（"+strings.Join(store.TriageStatuses, " / ")+"）")
	fs.StringVar(&note, "note", "", "判断の理由（省略すると記録済みのメモを残す）")
	fs.StringVar(&by, "by", "human", "記録者（human / agent）")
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
	if !store.ValidTriageStatus(status) {
		return usageError{"--status には " + strings.Join(store.TriageStatuses, "、") + " のどれかを指定してください"}
	}
	if !store.ValidTriageUpdater(by) {
		return usageError{"--by には human か agent を指定してください"}
	}
	var notePtr *string
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "note" {
			notePtr = &note
		}
	})

	st, _, err := c.openStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.SetTriage(ctx, ids[0], status, notePtr, by); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "#%d の triage を %s にしました（by %s）\n", ids[0], status, by)
	return nil
}

func cmdTriageClear(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	fs := newFlagSet("triage clear", stderr, &c, "triage clear <entry-id>")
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
	cleared, err := st.ClearTriage(ctx, ids[0])
	if err != nil {
		return err
	}
	if !cleared {
		fmt.Fprintf(stdout, "#%d には triage がありません\n", ids[0])
		return nil
	}
	fmt.Fprintf(stdout, "#%d の triage を消しました（未判断）\n", ids[0])
	return nil
}
