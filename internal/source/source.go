// Package source は監視対象リポジトリからロックファイルを取得する（github 方式・path 方式）。
package source

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"

	"github.com/thinkAmi/ghsa-watch/internal/inventory"
)

// Lockfile はリポジトリ内のロックファイル 1 つ。
type Lockfile struct {
	// Path はリポジトリのルートからの相対パス（"/" 区切り）。
	Path string
	// Hash は変更検知用の値（blob SHA、またはファイル内容のハッシュ）。
	Hash string
}

// Head はリポジトリの現在の状態。
type Head struct {
	DefaultBranch string
	// SHA は HEAD のコミット SHA。作業ツリーを読む path 方式では空（毎回ファイルのハッシュで判定する）。
	SHA string
}

// Source はロックファイルの取得元。
type Source interface {
	// Head は現在の HEAD を返す。前回と同じなら、呼び出し側は List と Read を省略できる。
	Head(ctx context.Context) (Head, error)
	// List はロックファイルの一覧を返す。
	List(ctx context.Context, head Head) ([]Lockfile, error)
	// Read はロックファイルの中身を返す。
	Read(ctx context.Context, lf Lockfile) ([]byte, error)
}

// FilterLockfiles は、パスの一覧からロックファイルを選ぶ。
// manifests が指定されていればそのパスだけを選び、見つからないものは missing として返す。
func FilterLockfiles(all []Lockfile, manifests []string) (found []Lockfile, missing []string) {
	if len(manifests) == 0 {
		for _, lf := range all {
			if inventory.IsLockfile(lf.Path) {
				found = append(found, lf)
			}
		}
		return found, nil
	}
	byPath := map[string]Lockfile{}
	for _, lf := range all {
		byPath[lf.Path] = lf
	}
	for _, m := range manifests {
		lf, ok := byPath[m]
		if !ok {
			missing = append(missing, m)
			continue
		}
		if _, ok := inventory.EcosystemOf(m); !ok {
			missing = append(missing, m+"（対応していない形式）")
			continue
		}
		found = append(found, lf)
	}
	slices.SortFunc(found, func(a, b Lockfile) int { return strings.Compare(a.Path, b.Path) })
	return found, missing
}

// GitHubToken は GitHub のトークンを取得する。
// GH_TOKEN、GITHUB_TOKEN の順に環境変数を見て、なければ `gh auth token` を実行する。
func GitHubToken(ctx context.Context) (string, error) {
	for _, k := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v, nil
		}
	}
	out, err := exec.CommandContext(ctx, "gh", "auth", "token").Output()
	if err != nil {
		return "", fmt.Errorf("GitHub のトークンを取得できません（`gh auth login` を実行するか、GH_TOKEN を設定してください）: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func cleanRel(p string) string { return path.Clean(strings.TrimPrefix(p, "./")) }
