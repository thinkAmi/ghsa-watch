package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// 環境変数の名前。
const (
	EnvHome   = "GHSA_WATCH_HOME"
	EnvConfig = "GHSA_WATCH_CONFIG"
	EnvDB     = "GHSA_WATCH_DB"
)

const appDir = "ghsa-watch"

// Paths は設定ファイル、DB、キャッシュの置き場所と、それぞれがどの指定で決まったかを表す。
type Paths struct {
	Config       string
	ConfigSource string
	DB           string
	DBSource     string
	Cache        string
	CacheSource  string
}

// LockFile は sync の多重起動を防ぐロックファイルのパス。
func (p Paths) LockFile() string { return p.DB + ".lock" }

// OSVCacheDir は OSV の all.zip を保存するディレクトリ。
func (p Paths) OSVCacheDir() string { return filepath.Join(p.Cache, "osv") }

// ResolvePaths は置き場所を決める。優先順位は次のとおり。
//
//  1. コマンドラインのフラグ（--config / --db）
//  2. 個別の環境変数（GHSA_WATCH_CONFIG / GHSA_WATCH_DB）
//  3. GHSA_WATCH_HOME（設定・DB・キャッシュをすべてこのディレクトリにまとめる）
//  4. XDG の環境変数（XDG_CONFIG_HOME / XDG_DATA_HOME / XDG_CACHE_HOME）
//  5. 既定値（~/.config/ghsa-watch、~/.local/share/ghsa-watch、~/.cache/ghsa-watch）
//
// macOS でも ~/Library ではなく XDG 風のパスを使う。
func ResolvePaths(flagConfig, flagDB string) (Paths, error) {
	return resolvePaths(flagConfig, flagDB, os.Getenv, os.UserHomeDir)
}

func resolvePaths(flagConfig, flagDB string, getenv func(string) string, homeDir func() (string, error)) (Paths, error) {
	var p Paths

	home := ""
	needHome := func() (string, error) {
		if home != "" {
			return home, nil
		}
		h, err := homeDir()
		if err != nil {
			return "", fmt.Errorf("ホームディレクトリがわかりません: %w", err)
		}
		home = h
		return home, nil
	}

	base := func(xdgEnv, defaultRel string) (string, string, error) {
		if h := getenv(EnvHome); h != "" {
			return h, EnvHome, nil
		}
		if x := getenv(xdgEnv); x != "" && filepath.IsAbs(x) {
			return filepath.Join(x, appDir), xdgEnv, nil
		}
		h, err := needHome()
		if err != nil {
			return "", "", err
		}
		return filepath.Join(h, defaultRel, appDir), "既定値", nil
	}

	expand := func(v string) (string, error) {
		e, err := ExpandHome(v)
		if err != nil {
			return "", err
		}
		return filepath.Abs(e)
	}

	switch {
	case flagConfig != "":
		v, err := expand(flagConfig)
		if err != nil {
			return p, err
		}
		p.Config, p.ConfigSource = v, "--config"
	case getenv(EnvConfig) != "":
		v, err := expand(getenv(EnvConfig))
		if err != nil {
			return p, err
		}
		p.Config, p.ConfigSource = v, EnvConfig
	default:
		dir, src, err := base("XDG_CONFIG_HOME", ".config")
		if err != nil {
			return p, err
		}
		p.Config, p.ConfigSource = filepath.Join(dir, "config.toml"), src
	}

	switch {
	case flagDB != "":
		v, err := expand(flagDB)
		if err != nil {
			return p, err
		}
		p.DB, p.DBSource = v, "--db"
	case getenv(EnvDB) != "":
		v, err := expand(getenv(EnvDB))
		if err != nil {
			return p, err
		}
		p.DB, p.DBSource = v, EnvDB
	default:
		dir, src, err := base("XDG_DATA_HOME", filepath.Join(".local", "share"))
		if err != nil {
			return p, err
		}
		p.DB, p.DBSource = filepath.Join(dir, "ghsa-watch.sqlite"), src
	}

	dir, src, err := base("XDG_CACHE_HOME", ".cache")
	if err != nil {
		return p, err
	}
	if src == EnvHome {
		dir = filepath.Join(dir, "cache")
	}
	p.Cache, p.CacheSource = dir, src

	return p, nil
}
