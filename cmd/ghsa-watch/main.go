// ghsa-watch は、自分のリポジトリの依存（推移的依存を含む）の脆弱性情報を集めて、
// リポジトリ単位で未読・既読を管理するツール。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/thinkAmi/ghsa-watch/internal/httpc"
)

var version = "dev"

const usage = `使い方: ghsa-watch <コマンド> [オプション]

コマンド:
  init      設定ファイルのひな形を作る
  paths     設定ファイル・DB・キャッシュの置き場所を表示する
  sync      依存の棚卸しから照合、エントリの更新までを実行する
  inventory sync のうち、依存の棚卸しだけを実行する
  fetch     sync のうち、脆弱性データと依存先リポジトリの advisory の取得だけを実行する
  match     sync のうち、照合とエントリの更新だけを実行する（通信しない）
  status    API の回数制限、未処理の件数、最終 sync を表示する
  list      エントリの一覧を表示する
  show      エントリの詳細を表示する
  read      エントリを既読（--unread で未読）にする
  serve     ブラウザ用の画面を起動する（127.0.0.1 だけで待ち受ける）
  agent     AI エージェント向けの出力（summary / list / show）
  triage    エントリの影響の判断を記録する（set / clear）
  version   バージョンを表示する

共通オプション:
  --config <path>   設定ファイル（既定: ~/.config/ghsa-watch/config.toml）
  --db <path>       DB ファイル（既定: ~/.local/share/ghsa-watch/ghsa-watch.sqlite）

各コマンドの詳細は ghsa-watch <コマンド> -h で表示します。
`

func main() {
	httpc.Version = version
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "init":
		err = cmdInit(ctx, rest, stdout, stderr)
	case "paths":
		err = cmdPaths(ctx, rest, stdout, stderr)
	case "sync", "inventory", "fetch", "match":
		err = cmdSyncLike(ctx, syncCommands[cmd], rest, stdout, stderr)
	case "status":
		err = cmdStatus(ctx, rest, stdout, stderr)
	case "list":
		err = cmdList(ctx, rest, stdout, stderr)
	case "show":
		err = cmdShow(ctx, rest, stdout, stderr)
	case "read":
		err = cmdRead(ctx, rest, stdout, stderr)
	case "serve":
		err = cmdServe(ctx, rest, stdout, stderr)
	case "agent":
		err = cmdAgent(ctx, rest, stdout, stderr)
	case "triage":
		err = cmdTriage(ctx, rest, stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, "ghsa-watch", version)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "不明なコマンドです: %s\n\n%s", cmd, usage)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var ue usageError
		if errors.As(err, &ue) {
			fmt.Fprintln(stderr, "ghsa-watch:", err)
			return 2
		}
		fmt.Fprintln(stderr, "ghsa-watch:", err)
		return 1
	}
	return 0
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }
