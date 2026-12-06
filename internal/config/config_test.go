package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad_DesignExample(t *testing.T) {
	p := writeConfig(t, `
[github]
reserve = 300

[[folder]]
name = "Rails"

  [[folder.repo]]
  github = "thinkAmi-sandbox/railroads_test_app"

  [[folder.repo]]
  github = "thinkAmi-sandbox/oidc_op_rp-sample"
  manifests = ["./rails_open_id_provider/Gemfile.lock"]

  [[folder.repo]]
  path  = "~/src/my_private_app"
  name  = "my_private_app"
  ref   = "origin/main"
  fetch = true

[privacy]
exclude_packages = ["my-company-*", "@my-org/*"]
`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.GitHub.Reserve != 300 || c.GitHub.MaxRequestsPerSync != DefaultMaxRequestsPerSync {
		t.Errorf("github = %+v", c.GitHub)
	}
	repos := c.Folders[0].Repos
	if got := repos[0].DisplayName(); got != "railroads_test_app" {
		t.Errorf("DisplayName = %q", got)
	}
	if got := repos[0].Key(); got != "github:thinkami-sandbox/railroads_test_app" {
		t.Errorf("Key = %q", got)
	}
	if got := repos[1].Manifests[0]; got != "rails_open_id_provider/Gemfile.lock" {
		t.Errorf("manifest = %q", got)
	}
	home, _ := os.UserHomeDir()
	if got := repos[2].Path; got != filepath.Join(home, "src/my_private_app") {
		t.Errorf("path = %q", got)
	}
	if repos[2].Type() != SourcePath || !repos[2].Fetch || repos[2].Ref != "origin/main" {
		t.Errorf("repo = %+v", repos[2])
	}
	if len(c.Privacy.ExcludePackages) != 2 {
		t.Errorf("privacy = %+v", c.Privacy)
	}
}

func TestLoad_Errors(t *testing.T) {
	cases := map[string]struct {
		body string
		want string
	}{
		"github と path の両方": {`[[folder]]
name = "a"
  [[folder.repo]]
  github = "o/r"
  path = "/tmp/x"`, "同時に指定できません"},
		"どちらもない": {`[[folder]]
name = "a"
  [[folder.repo]]
  name = "x"`, "どちらかを指定"},
		"github の形式": {`[[folder]]
name = "a"
  [[folder.repo]]
  github = "only-owner"`, "owner/repo"},
		"表示名の重複": {`[[folder]]
name = "a"
  [[folder.repo]]
  github = "o1/app"
  [[folder.repo]]
  github = "o2/app"`, "重複"},
		"同じリポジトリ": {`[[folder]]
name = "a"
  [[folder.repo]]
  github = "o/app"
[[folder]]
name = "b"
  [[folder.repo]]
  github = "O/App"
  name = "other"`, "同じリポジトリ"},
		"不明なキー": {`[[folder]]
name = "a"
  [[folder.repo]]
  githb = "o/app"`, "不明なキー"},
		"manifests の親ディレクトリ": {`[[folder]]
name = "a"
  [[folder.repo]]
  github = "o/app"
  manifests = ["../x/Gemfile.lock"]`, "相対パス"},
		"github で ref": {`[[folder]]
name = "a"
  [[folder.repo]]
  github = "o/app"
  ref = "main"`, "path 方式でだけ"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoad_NotFound(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "nope.toml"))
	if err == nil || !strings.Contains(err.Error(), "ghsa-watch init") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolvePaths(t *testing.T) {
	home := func() (string, error) { return "/Users/me", nil }
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	t.Run("既定値", func(t *testing.T) {
		p, err := resolvePaths("", "", env(nil), home)
		if err != nil {
			t.Fatal(err)
		}
		if p.Config != "/Users/me/.config/ghsa-watch/config.toml" || p.ConfigSource != "既定値" {
			t.Errorf("config = %s (%s)", p.Config, p.ConfigSource)
		}
		if p.DB != "/Users/me/.local/share/ghsa-watch/ghsa-watch.sqlite" {
			t.Errorf("db = %s", p.DB)
		}
		if p.Cache != "/Users/me/.cache/ghsa-watch" || p.OSVCacheDir() != "/Users/me/.cache/ghsa-watch/osv" {
			t.Errorf("cache = %s", p.Cache)
		}
		if p.LockFile() != p.DB+".lock" {
			t.Errorf("lock = %s", p.LockFile())
		}
	})
	t.Run("XDG", func(t *testing.T) {
		p, _ := resolvePaths("", "", env(map[string]string{"XDG_CONFIG_HOME": "/x/conf", "XDG_DATA_HOME": "/x/data", "XDG_CACHE_HOME": "relative"}), home)
		if p.Config != "/x/conf/ghsa-watch/config.toml" || p.DB != "/x/data/ghsa-watch/ghsa-watch.sqlite" {
			t.Errorf("paths = %+v", p)
		}
		// 相対パスの XDG は仕様どおり無視する
		if p.Cache != "/Users/me/.cache/ghsa-watch" {
			t.Errorf("cache = %s", p.Cache)
		}
	})
	t.Run("GHSA_WATCH_HOME", func(t *testing.T) {
		p, _ := resolvePaths("", "", env(map[string]string{EnvHome: "/h", "XDG_CONFIG_HOME": "/x"}), home)
		if p.Config != "/h/config.toml" || p.DB != "/h/ghsa-watch.sqlite" || p.Cache != "/h/cache" || p.ConfigSource != EnvHome {
			t.Errorf("paths = %+v", p)
		}
	})
	t.Run("個別の環境変数とフラグ", func(t *testing.T) {
		p, _ := resolvePaths("", "/flag/db.sqlite", env(map[string]string{EnvHome: "/h", EnvConfig: "/e/c.toml", EnvDB: "/e/db.sqlite"}), home)
		if p.Config != "/e/c.toml" || p.ConfigSource != EnvConfig {
			t.Errorf("config = %s (%s)", p.Config, p.ConfigSource)
		}
		if p.DB != "/flag/db.sqlite" || p.DBSource != "--db" {
			t.Errorf("db = %s (%s)", p.DB, p.DBSource)
		}
	})
	t.Run("ホームディレクトリがわからない", func(t *testing.T) {
		_, err := resolvePaths("", "", env(nil), func() (string, error) { return "", errors.New("no home") })
		if err == nil {
			t.Fatal("want error")
		}
	})
}
