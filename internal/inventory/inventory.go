// Package inventory はロックファイルを osv-scalibr の extractor で解析し、依存の一覧にする。
package inventory

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"testing/fstest"
	"time"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	jsmeta "github.com/google/osv-scalibr/extractor/filesystem/language/javascript/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagelockjson"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/pnpmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/yarnlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/ruby/gemfilelock"
	"github.com/google/osv-scalibr/purl"
)

// OSV のエコシステム名。
const (
	EcosystemRubyGems = "RubyGems"
	EcosystemNPM      = "npm"
)

// Dep はマニフェスト 1 つに含まれる依存 1 つ。
type Dep struct {
	Ecosystem string
	Name      string
	Version   string
	// IsDirect は直接依存かどうか。判定できない形式では nil。
	IsDirect *bool
	// IsPublic は公開レジストリ（rubygems.org、registry.npmjs.org）由来か。
	// 第三者サービスへの問い合わせ可否の判定に使う。
	IsPublic bool
}

// Key は同じマニフェスト内での重複判定に使う。
func (d Dep) Key() string { return d.Ecosystem + "\x00" + d.Name + "\x00" + d.Version }

// lockfile の種類ごとの情報。
type kind struct {
	ecosystem string
	newFn     func() (filesystem.Extractor, error)
}

var kinds = map[string]kind{
	"Gemfile.lock":      {EcosystemRubyGems, func() (filesystem.Extractor, error) { return gemfilelock.New(nil) }},
	"yarn.lock":         {EcosystemNPM, func() (filesystem.Extractor, error) { return yarnlock.New(nil) }},
	"pnpm-lock.yaml":    {EcosystemNPM, func() (filesystem.Extractor, error) { return pnpmlock.New(nil) }},
	"package-lock.json": {EcosystemNPM, func() (filesystem.Extractor, error) { return packagelockjson.New(nil) }},
}

// IsLockfile はロックファイルとして扱うパスかを返す。node_modules と vendor の中は除外する。
func IsLockfile(p string) bool {
	if _, ok := kinds[path.Base(p)]; !ok {
		return false
	}
	for _, seg := range strings.Split(path.Dir(p), "/") {
		if seg == "node_modules" || seg == "vendor" {
			return false
		}
	}
	return true
}

// EcosystemOf はロックファイルのエコシステムを返す。
func EcosystemOf(p string) (string, bool) {
	k, ok := kinds[path.Base(p)]
	return k.ecosystem, ok
}

// Parse はロックファイルの内容を解析する。p はリポジトリのルートからの相対パス。
// 中身はメモリ上で渡し、ディスクには書かない。
// rc は pnpm と yarn berry の公開判定に使うレジストリの設定（nil ならすべて npmjs とみなす）。
func Parse(ctx context.Context, p string, content []byte, rc *RegistryConfig) ([]Dep, error) {
	k, ok := kinds[path.Base(p)]
	if !ok {
		return nil, fmt.Errorf("対応していないロックファイルです: %s", p)
	}
	ex, err := k.newFn()
	if err != nil {
		return nil, err
	}

	// package-lock.json の extractor は、同じディレクトリの npm-shrinkwrap.json の有無を FS で確かめる。
	// ロックファイル 1 つだけを置いたメモリ上の FS を渡す。
	mfs := fstest.MapFS{p: &fstest.MapFile{Data: content, Mode: 0o644, ModTime: time.Unix(0, 0)}}
	info, err := mfs.Stat(p)
	if err != nil {
		return nil, err
	}
	inv, err := ex.Extract(ctx, &filesystem.ScanInput{
		FS:     mfs,
		Path:   p,
		Root:   "/",
		Info:   info,
		Reader: bytes.NewReader(content),
	})
	if err != nil {
		return nil, fmt.Errorf("%s を解析できません: %w", p, err)
	}

	var classify func(*extractor.Package) (isPublic bool, isDirect *bool)
	switch path.Base(p) {
	case "Gemfile.lock":
		g := scanGemfileLock(content)
		classify = g.classify
	case "yarn.lock":
		y := newYarnSources(content, rc)
		classify = y.classify
	case "pnpm-lock.yaml":
		classify = func(pkg *extractor.Package) (bool, *bool) {
			// pnpm の extractor はレジストリの URL を返さないため、git 由来以外で、
			// .npmrc などで npmjs 以外のレジストリを指定していないものを公開とみなす。
			return pkg.PURLType == purl.TypeNPM && rc.IsPublic(pkg.Name), nil
		}
	case "package-lock.json":
		classify = func(pkg *extractor.Package) (bool, *bool) {
			if pkg.PURLType != purl.TypeNPM {
				return false, nil
			}
			if m, ok := pkg.Metadata.(*jsmeta.JavascriptPackageMetadata); ok {
				return m.Source == jsmeta.PublicRegistry, nil
			}
			return false, nil
		}
	}

	seen := map[string]int{}
	var deps []Dep
	for _, pkg := range inv.Packages {
		if pkg.Name == "" || pkg.Version == "" {
			continue
		}
		isPublic, isDirect := classify(pkg)
		d := Dep{
			Ecosystem: k.ecosystem,
			Name:      pkg.Name,
			Version:   pkg.Version,
			IsDirect:  isDirect,
			IsPublic:  isPublic,
		}
		if i, ok := seen[d.Key()]; ok {
			// Gemfile.lock のプラットフォーム違い、yarn.lock の複数の指定子などで重複する。
			prev := &deps[i]
			prev.IsPublic = prev.IsPublic && d.IsPublic
			if d.IsDirect != nil && *d.IsDirect {
				prev.IsDirect = d.IsDirect
			}
			continue
		}
		seen[d.Key()] = len(deps)
		deps = append(deps, d)
	}
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Name != deps[j].Name {
			return deps[i].Name < deps[j].Name
		}
		return deps[i].Version < deps[j].Version
	})
	return deps, nil
}

func lineOf(pkg *extractor.Package) int {
	if pkg.Location.Descriptor == nil || pkg.Location.Descriptor.File == nil {
		return 0
	}
	return pkg.Location.Descriptor.File.LineNumber
}

// gemfileLock は Gemfile.lock のセクション情報。extractor が返さない「どのセクション由来か」と
// DEPENDENCIES（直接依存）を補うために、行番号との対応だけを読む。
type gemfileLock struct {
	// lineSection は行番号（1 始まり）→ セクションの情報。
	lineSection map[int]gemSection
	direct      map[string]bool
}

type gemSection struct {
	name   string // GEM、GIT、PATH など
	remote string
}

var publicGemRemotes = []string{"https://rubygems.org/", "https://rubygems.org", "http://rubygems.org/"}

func scanGemfileLock(content []byte) gemfileLock {
	g := gemfileLock{lineSection: map[int]gemSection{}, direct: map[string]bool{}}
	var cur gemSection
	for i, line := range strings.Split(string(content), "\n") {
		lineNo := i + 1
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			cur = gemSection{name: line}
			continue
		}
		if strings.HasPrefix(line, "  remote: ") {
			cur.remote = strings.TrimSpace(strings.TrimPrefix(line, "  remote: "))
			continue
		}
		if strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     ") {
			g.lineSection[lineNo] = cur
		}
		if cur.name == "DEPENDENCIES" && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") {
			name := strings.TrimSpace(line)
			name, _, _ = strings.Cut(name, " ")
			name = strings.TrimSuffix(name, "!")
			g.direct[name] = true
		}
	}
	return g
}

func (g gemfileLock) classify(pkg *extractor.Package) (bool, *bool) {
	sec := g.lineSection[lineOf(pkg)]
	isPublic := sec.name == "GEM" && slices.Contains(publicGemRemotes, sec.remote)
	direct := g.direct[pkg.Name]
	return isPublic, &direct
}

// yarnSources は yarn.lock の各パッケージの取得元を読む。
type yarnSources struct {
	lines []string
	rc    *RegistryConfig
}

func newYarnSources(content []byte, rc *RegistryConfig) yarnSources {
	return yarnSources{lines: strings.Split(string(content), "\n"), rc: rc}
}

func (y yarnSources) classify(pkg *extractor.Package) (bool, *bool) {
	if pkg.PURLType != purl.TypeNPM {
		return false, nil
	}
	start := lineOf(pkg) // ヘッダー行（1 始まり）
	if start <= 0 || start > len(y.lines) {
		return false, nil
	}
	for _, line := range y.lines[start:] {
		line = strings.TrimRight(line, "\r")
		if line == "" || !strings.HasPrefix(line, " ") {
			break
		}
		t := strings.TrimSpace(line)
		// yarn v1: resolved "https://registry.yarnpkg.com/..."
		if v, ok := strings.CutPrefix(t, "resolved "); ok {
			u := strings.Trim(v, `"`)
			return strings.HasPrefix(u, "https://registry.yarnpkg.com/") || strings.HasPrefix(u, "https://registry.npmjs.org/"), nil
		}
		// yarn v2 以降: resolution: "name@npm:1.2.3"（レジストリの URL は .yarnrc.yml 側にある）
		if v, ok := strings.CutPrefix(t, "resolution: "); ok {
			return strings.Contains(strings.Trim(v, `"`), "@npm:") && y.rc.IsPublic(pkg.Name), nil
		}
	}
	return false, nil
}
