package inventory

import (
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

// RegistryConfig は pnpm と yarn berry（v2 以降）のレジストリの設定。
// この 2 つのロックファイルにはレジストリの URL がないので、同じディレクトリから
// リポジトリのルートまでの .npmrc と .yarnrc.yml を読み、npmjs 以外から取得するパッケージを
// 公開とみなさないようにする（設計 §11.2 の 3）。
//
// どの設定ファイルも「非公開」の側に倒して合わせる（どれか 1 つでも npmjs 以外を指していれば非公開）。
type RegistryConfig struct {
	defaultPrivate bool
	privateScopes  map[string]bool
}

// NewRegistryConfig は空の設定（すべて npmjs から取得する）を作る。
func NewRegistryConfig() *RegistryConfig {
	return &RegistryConfig{privateScopes: map[string]bool{}}
}

// RegistryConfigFiles はロックファイルに対して読む設定ファイルのパスを、近い順に返す。
// pnpm-lock.yaml と yarn.lock 以外は空。
func RegistryConfigFiles(lockPath string) []string {
	switch path.Base(lockPath) {
	case "pnpm-lock.yaml", "yarn.lock":
	default:
		return nil
	}
	var out []string
	dir := path.Dir(lockPath)
	for {
		for _, name := range []string{".npmrc", ".yarnrc.yml"} {
			out = append(out, path.Join(dir, name))
		}
		if dir == "." || dir == "/" {
			return out
		}
		dir = path.Dir(dir)
	}
}

// AddFile は設定ファイルを 1 つ読み込む。p はファイル名で種類を見分けるために使う。
func (rc *RegistryConfig) AddFile(p string, content []byte) {
	switch path.Base(p) {
	case ".npmrc":
		rc.AddNPMRC(content)
	case ".yarnrc.yml":
		rc.AddYarnRC(content)
	}
}

// AddNPMRC は .npmrc を読む。registry= と @scope:registry= だけを見る（認証情報は読まない）。
func (rc *RegistryConfig) AddNPMRC(content []byte) {
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch {
		case key == "registry":
			if !IsPublicRegistryURL(value) {
				rc.defaultPrivate = true
			}
		case strings.HasPrefix(key, "@") && strings.HasSuffix(key, ":registry"):
			if !IsPublicRegistryURL(value) {
				rc.privateScopes[strings.ToLower(strings.TrimSuffix(key, ":registry"))] = true
			}
		}
	}
}

// AddYarnRC は .yarnrc.yml を読む。npmRegistryServer と npmScopes だけを見る。
// npmScopes に書かれたスコープは、レジストリが npmjs でも認証付きの private パッケージの
// ことがあるので、npmRegistryServer で npmjs を明示していない限り非公開とみなす。
// 読めない場合は、すべてを非公開とみなす。
func (rc *RegistryConfig) AddYarnRC(content []byte) {
	var y struct {
		NPMRegistryServer string `yaml:"npmRegistryServer"`
		NPMScopes         map[string]struct {
			NPMRegistryServer string `yaml:"npmRegistryServer"`
		} `yaml:"npmScopes"`
	}
	if err := yaml.Unmarshal(content, &y); err != nil {
		rc.defaultPrivate = true
		return
	}
	if y.NPMRegistryServer != "" && !IsPublicRegistryURL(y.NPMRegistryServer) {
		rc.defaultPrivate = true
	}
	for scope, sc := range y.NPMScopes {
		if sc.NPMRegistryServer == "" || !IsPublicRegistryURL(sc.NPMRegistryServer) {
			rc.privateScopes["@"+strings.ToLower(strings.TrimPrefix(scope, "@"))] = true
		}
	}
}

// IsPublic は、このパッケージを公開レジストリ（npmjs）から取得するかを返す。
func (rc *RegistryConfig) IsPublic(name string) bool {
	if rc == nil {
		return true
	}
	if rc.defaultPrivate {
		return false
	}
	if scope, _, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(scope, "@") {
		return !rc.privateScopes[strings.ToLower(scope)]
	}
	return true
}

// IsPublicRegistryURL は npm の公開レジストリの URL かを返す。環境変数の参照（${...}）は公開とみなさない。
func IsPublicRegistryURL(u string) bool {
	u = strings.ToLower(strings.TrimSpace(u))
	if strings.Contains(u, "${") {
		return false
	}
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	u = strings.TrimSuffix(u, "/")
	return u == "registry.npmjs.org" || u == "registry.yarnpkg.com"
}
