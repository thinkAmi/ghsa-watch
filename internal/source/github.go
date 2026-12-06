package source

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/thinkAmi/ghsa-watch/internal/httpc"
)

// GitHub は GitHub API でロックファイルを取得する。デフォルトブランチの最新だけを読む。
type GitHub struct {
	Client  *httpc.Client
	Owner   string
	Repo    string
	BaseURL string // 既定は https://api.github.com
}

func (g *GitHub) base() string {
	if g.BaseURL != "" {
		return strings.TrimRight(g.BaseURL, "/")
	}
	return "https://" + httpc.HostGitHubAPI
}

func (g *GitHub) repoURL(suffix string) string {
	return fmt.Sprintf("%s/repos/%s/%s%s", g.base(), url.PathEscape(g.Owner), url.PathEscape(g.Repo), suffix)
}

func (g *GitHub) getJSON(ctx context.Context, u string, v any) error {
	body, _, err := g.Client.Get(ctx, u, http.Header{"Accept": {"application/vnd.github+json"}})
	if err != nil {
		if httpc.IsStatus(err, http.StatusNotFound) {
			return fmt.Errorf("見つからないか、読み取り権限がありません（private リポジトリはトークンの権限を確認してください）: %w", err)
		}
		return err
	}
	return json.Unmarshal(body, v)
}

// Head はデフォルトブランチと、その最新のコミット SHA を返す。
func (g *GitHub) Head(ctx context.Context) (Head, error) {
	var repo struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := g.getJSON(ctx, g.repoURL(""), &repo); err != nil {
		return Head{}, err
	}
	if repo.DefaultBranch == "" {
		return Head{}, fmt.Errorf("%s/%s: デフォルトブランチがありません（空のリポジトリ？）", g.Owner, g.Repo)
	}
	body, _, err := g.Client.Get(ctx, g.repoURL("/commits/"+url.PathEscape(repo.DefaultBranch)),
		http.Header{"Accept": {"application/vnd.github.sha"}})
	if err != nil {
		return Head{}, err
	}
	return Head{DefaultBranch: repo.DefaultBranch, SHA: strings.TrimSpace(string(body))}, nil
}

// List はコミットのツリーを再帰的に取得し、全ファイルを返す。
func (g *GitHub) List(ctx context.Context, head Head) ([]Lockfile, error) {
	var tree struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"tree"`
		Truncated bool `json:"truncated"`
	}
	if err := g.getJSON(ctx, g.repoURL("/git/trees/"+url.PathEscape(head.SHA)+"?recursive=1"), &tree); err != nil {
		return nil, err
	}
	if tree.Truncated {
		return nil, fmt.Errorf("%s/%s: ファイル数が多く、ツリーが途中で切れています。設定ファイルの manifests でロックファイルを指定してください", g.Owner, g.Repo)
	}
	var out []Lockfile
	for _, e := range tree.Tree {
		if e.Type != "blob" {
			continue
		}
		out = append(out, Lockfile{Path: cleanRel(e.Path), Hash: e.SHA})
	}
	return out, nil
}

// Read はロックファイルの blob を取得する。
func (g *GitHub) Read(ctx context.Context, lf Lockfile) ([]byte, error) {
	body, _, err := g.Client.Get(ctx, g.repoURL("/git/blobs/"+url.PathEscape(lf.Hash)),
		http.Header{"Accept": {"application/vnd.github.raw+json"}})
	if err != nil {
		return nil, fmt.Errorf("%s を取得できません: %w", lf.Path, err)
	}
	return body, nil
}
