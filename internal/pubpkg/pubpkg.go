// Package pubpkg は「公開レジストリのパッケージ名」を表す型（設計 §11.2 の 2）。
//
// 第三者（deps.dev、rubygems.org、npm registry）への問い合わせ関数は、この型しか受け取らない。
// この型の値を作ってよいのは internal/store の PublicPackages だけで、そこでは
//   - すべてのマニフェストで公開レジストリ由来と判定されている（manifest_packages.is_public）
//   - privacy.exclude_packages に一致しない
//
// パッケージだけを選ぶ。New を呼んでよい場所は pubpkg_test.go の TestNewIsOnlyCalledFromStore で確かめている。
package pubpkg

import (
	"fmt"
	"regexp"
	"strings"
)

// エコシステム（OSV の名前）。
const (
	RubyGems = "RubyGems"
	NPM      = "npm"
)

// Name は公開レジストリにあると判定したパッケージの名前。フィールドは外から書き換えられない。
type Name struct {
	ecosystem string
	name      string
}

var (
	// npm のパッケージ名（https://github.com/npm/validate-npm-package-name の規則を緩めたもの）。
	npmName = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9._~-][a-z0-9._~-]*$`)
	gemName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// New は Name を作る。internal/store 以外から呼ばない。
// 名前がレジストリの規則に合わないもの（パスや URL が混ざったものなど）はエラーにする。
func New(ecosystem, name string) (Name, error) {
	var ok bool
	switch ecosystem {
	case NPM:
		ok = len(name) <= 214 && npmName.MatchString(strings.ToLower(name))
	case RubyGems:
		ok = len(name) <= 200 && gemName.MatchString(name)
	default:
		return Name{}, fmt.Errorf("対応していないエコシステムです: %s", ecosystem)
	}
	if !ok {
		return Name{}, fmt.Errorf("%s のパッケージ名として正しくありません: %q", ecosystem, name)
	}
	return Name{ecosystem: ecosystem, name: name}, nil
}

// Ecosystem はエコシステムを返す。
func (n Name) Ecosystem() string { return n.ecosystem }

// Name はパッケージ名を返す。
func (n Name) Name() string { return n.name }

// IsZero は値が空かを返す。
func (n Name) IsZero() bool { return n.name == "" }

func (n Name) String() string { return n.ecosystem + "/" + n.name }
