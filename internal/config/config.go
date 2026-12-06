// Package config は設定ファイル（TOML）の読み込みと検証を行う。
package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config は設定ファイル全体を表す。
type Config struct {
	GitHub  GitHub   `toml:"github"`
	Folders []Folder `toml:"folder"`
	Privacy Privacy  `toml:"privacy"`
}

// GitHub は GitHub API の利用に関する設定。
type GitHub struct {
	// Reserve は他のツールのために残しておく API の回数（第2段階以降で使う）。
	Reserve int `toml:"reserve"`
	// MaxRequestsPerSync は 1 回の sync で使う API 回数の上限（第2段階以降で使う）。
	MaxRequestsPerSync int `toml:"max_requests_per_sync"`
}

// Folder はリポジトリをまとめるフォルダ。1 階層だけ。
type Folder struct {
	Name  string `toml:"name"`
	Repos []Repo `toml:"repo"`
}

// Repo は監視対象リポジトリ 1 つ。GitHub と Path のどちらか一方を指定する。
type Repo struct {
	// GitHub は "owner/repo" 形式。
	GitHub string `toml:"github"`
	// Path はローカルの clone のパス。"~" で始まる場合はホームディレクトリに展開する。
	Path string `toml:"path"`
	// Name は表示名。省略時は GitHub のリポジトリ名、またはパスの末尾。
	Name string `toml:"name"`
	// Ref は path 方式で読むブランチなど。省略時は作業ツリーをそのまま読む。
	Ref string `toml:"ref"`
	// Fetch が true なら、path 方式で sync の前に git fetch する。
	Fetch bool `toml:"fetch"`
	// Manifests はロックファイルのパス（リポジトリのルートからの相対パス）。省略時は自動検出。
	Manifests []string `toml:"manifests"`
}

// Privacy は第三者サービスへの問い合わせに関する設定。
type Privacy struct {
	ExcludePackages []string `toml:"exclude_packages"`
}

// SourceType は監視対象の指定方式。
type SourceType string

const (
	SourceGitHub SourceType = "github"
	SourcePath   SourceType = "path"
)

// Type は Repo の指定方式を返す。
func (r Repo) Type() SourceType {
	if r.GitHub != "" {
		return SourceGitHub
	}
	return SourcePath
}

// Owner は github 方式の owner を返す。
func (r Repo) Owner() string {
	owner, _, _ := strings.Cut(r.GitHub, "/")
	return owner
}

// RepoName は github 方式のリポジトリ名を返す。
func (r Repo) RepoName() string {
	_, name, _ := strings.Cut(r.GitHub, "/")
	return name
}

// DisplayName は画面や CLI に出す名前を返す。
func (r Repo) DisplayName() string {
	if r.Name != "" {
		return r.Name
	}
	if r.Type() == SourceGitHub {
		return r.RepoName()
	}
	return filepath.Base(filepath.Clean(r.Path))
}

// Key は DB 上でリポジトリを識別するための値を返す。
func (r Repo) Key() string {
	if r.Type() == SourceGitHub {
		return "github:" + strings.ToLower(r.GitHub)
	}
	return "path:" + r.Path
}

// Defaults は省略時の値。
const (
	DefaultReserve            = 500
	DefaultMaxRequestsPerSync = 2000
)

// Load は設定ファイルを読み込み、既定値の補完と検証をする。
func Load(p string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(p, &c)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("設定ファイルが見つかりません: %s（`ghsa-watch init` でひな形を作れます。`ghsa-watch paths` で探す場所を確認できます）", p)
		}
		return nil, fmt.Errorf("設定ファイルを読めません: %s: %w", p, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("設定ファイルに不明なキーがあります: %s", strings.Join(keys, ", "))
	}
	if err := c.normalize(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) normalize() error {
	if c.GitHub.Reserve == 0 {
		c.GitHub.Reserve = DefaultReserve
	}
	if c.GitHub.MaxRequestsPerSync == 0 {
		c.GitHub.MaxRequestsPerSync = DefaultMaxRequestsPerSync
	}

	folderNames := map[string]bool{}
	keys := map[string]string{}
	names := map[string]string{}
	for fi := range c.Folders {
		f := &c.Folders[fi]
		if f.Name == "" {
			return fmt.Errorf("[[folder]] の %d 番目に name がありません", fi+1)
		}
		if folderNames[f.Name] {
			return fmt.Errorf("フォルダ名 %q が重複しています", f.Name)
		}
		folderNames[f.Name] = true

		for ri := range f.Repos {
			r := &f.Repos[ri]
			where := fmt.Sprintf("フォルダ %q の %d 番目のリポジトリ", f.Name, ri+1)
			switch {
			case r.GitHub != "" && r.Path != "":
				return fmt.Errorf("%s: github と path は同時に指定できません", where)
			case r.GitHub == "" && r.Path == "":
				return fmt.Errorf("%s: github か path のどちらかを指定してください", where)
			}
			if r.GitHub != "" {
				owner, name, ok := strings.Cut(r.GitHub, "/")
				if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
					return fmt.Errorf("%s: github は \"owner/repo\" の形式で指定してください: %q", where, r.GitHub)
				}
				if r.Ref != "" || r.Fetch {
					return fmt.Errorf("%s: ref と fetch は path 方式でだけ使えます", where)
				}
			}
			if r.Path != "" {
				expanded, err := ExpandHome(r.Path)
				if err != nil {
					return fmt.Errorf("%s: %w", where, err)
				}
				abs, err := filepath.Abs(expanded)
				if err != nil {
					return fmt.Errorf("%s: %w", where, err)
				}
				r.Path = abs
			}
			for mi, m := range r.Manifests {
				clean := path.Clean(filepath.ToSlash(m))
				if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
					return fmt.Errorf("%s: manifests にはリポジトリのルートからの相対パスを指定してください: %q", where, m)
				}
				r.Manifests[mi] = clean
			}

			if prev, ok := keys[r.Key()]; ok {
				return fmt.Errorf("%s: %s と同じリポジトリです", where, prev)
			}
			keys[r.Key()] = where
			if prev, ok := names[r.DisplayName()]; ok {
				return fmt.Errorf("%s: 表示名 %q が %s と重複しています。name で別の名前を付けてください", where, r.DisplayName(), prev)
			}
			names[r.DisplayName()] = where
		}
	}
	return nil
}

// ExpandHome は "~" と "~/..." をホームディレクトリに展開する。
func ExpandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("ホームディレクトリがわかりません: %w", err)
	}
	return filepath.Join(home, strings.TrimPrefix(p, "~")), nil
}

// Template は `ghsa-watch init` で作る設定ファイルのひな形。
const Template = `# ghsa-watch の設定ファイル
# このファイルには private リポジトリの名前やローカルのパスを書くことがあります。
# 公開リポジトリには入れないでください。

[github]
reserve = 500                 # GitHub API の予備として残す回数
max_requests_per_sync = 2000  # 1 回の sync で使う GitHub API の上限

# [[folder]]
# name = "Rails"
#
#   [[folder.repo]]
#   github = "owner/repo"                     # GitHub API でロックファイルを取得する
#   # manifests = ["app/Gemfile.lock"]        # 省略時は自動検出
#
#   [[folder.repo]]
#   path  = "~/src/my_private_app"            # ローカルの clone を読む
#   name  = "my_private_app"                  # 省略時はパスの末尾
#   ref   = "origin/main"                     # 省略時は作業ツリーをそのまま読む
#   fetch = true                              # sync の前に git fetch する

[privacy]
# 第三者サービスへの問い合わせから除外するパッケージ名のパターン
exclude_packages = []
`
