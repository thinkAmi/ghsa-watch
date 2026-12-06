package pubpkg

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestNew(t *testing.T) {
	ok := []struct{ eco, name string }{
		{NPM, "lodash"}, {NPM, "@babel/core"}, {NPM, "lodash.merge"}, {NPM, "JSONStream"},
		{RubyGems, "rack"}, {RubyGems, "net-imap"}, {RubyGems, "ActiveRecord_foo.bar"},
	}
	for _, c := range ok {
		if _, err := New(c.eco, c.name); err != nil {
			t.Errorf("New(%s, %s): %v", c.eco, c.name, err)
		}
	}
	ng := []struct{ eco, name string }{
		{NPM, ""}, {NPM, "../etc/passwd"}, {NPM, "a/b"}, {NPM, "@scope/a/b"}, {NPM, "https://x"},
		{RubyGems, "a/b"}, {RubyGems, ""}, {RubyGems, "-x"}, {"PyPI", "requests"},
	}
	for _, c := range ng {
		if _, err := New(c.eco, c.name); err == nil {
			t.Errorf("New(%s, %q) がエラーになりません", c.eco, c.name)
		}
	}
}

// TestNewIsOnlyCalledFromStore は、pubpkg.New を internal/store の外で呼んでいないことを確かめる（設計 §11.2 の 2）。
func TestNewIsOnlyCalledFromStore(t *testing.T) {
	root, _ := filepath.Abs("../..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == ".git" || name == "bin" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/store/") || strings.HasPrefix(rel, "internal/pubpkg/") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "pubpkg" && sel.Sel.Name == "New" {
				// テストでは偽の名前を作ってよい（テストのファイルは第三者に送らない）。
				if !strings.HasSuffix(rel, "_test.go") {
					t.Errorf("%s で pubpkg.New を呼んでいます。公開パッケージは store.PublicPackages から受け取ってください", rel)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
