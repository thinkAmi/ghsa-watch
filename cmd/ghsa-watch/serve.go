package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strconv"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/config"
	"github.com/thinkAmi/ghsa-watch/internal/store"
	"github.com/thinkAmi/ghsa-watch/internal/syncer"
	"github.com/thinkAmi/ghsa-watch/internal/web"
)

// defaultPort は serve の既定のポート。ブックマークできるよう固定にする（--port 0 なら空いているポート）。
const defaultPort = 8765

func cmdServe(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var c common
	var open bool
	var port int
	fs := newFlagSet("serve", stderr, &c, "serve [--open] [--port <n>]")
	fs.BoolVar(&open, "open", false, "起動したらブラウザで開く")
	fs.IntVar(&port, "port", defaultPort, "待ち受けるポート（127.0.0.1 だけで待ち受ける。0 なら空いているポート）")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	if port < 0 || port > 65535 {
		return usageError{"--port は 0〜65535 で指定してください"}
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

	srv, err := web.New(ctx, web.Options{
		Store:    st,
		LockFile: p.LockFile(),
		RunSync: func(ctx context.Context, log io.Writer) (*syncer.Summary, error) {
			// 設定ファイルは実行のたびに読み直す（serve を起動したまま監視対象を変えられるように）。
			cfg, err := config.Load(p.Config)
			if err != nil {
				return nil, err
			}
			return newSyncer(cfg, st, p, io.Discard, log).Run(ctx, syncer.Options{Phases: syncer.PhaseAll, Command: "sync"})
		},
		Reserve: func() int {
			if cfg, err := config.Load(p.Config); err == nil {
				return cfg.GitHub.Reserve
			}
			return config.DefaultReserve
		},
	})
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("127.0.0.1:%d で待ち受けられません（別のポートは --port で指定できます）: %w", port, err)
	}
	addr := ln.Addr().String()
	srv.SetAddr(addr)
	url := "http://" + addr + "/"
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}

	fmt.Fprintf(stdout, "ghsa-watch の画面: %s（終了は Ctrl+C）\n", url)
	if open {
		if err := openBrowser(url); err != nil {
			fmt.Fprintf(stderr, "ブラウザを開けません: %v\n", err)
		}
	}

	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		// 画面から始めた sync は ctx の取り消しで止まり、実行記録を残して終わる。
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return hs.Shutdown(sctx)
	}
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}
