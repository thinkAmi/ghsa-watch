package source

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Path はローカルの clone からロックファイルを読む。
// Ref が空なら作業ツリー（コミット前も含む）を、指定があればそのブランチなどを読む。
type Path struct {
	Dir   string
	Ref   string
	Fetch bool
}

func (p *Path) git(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", p.Dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// Head は必要なら git fetch してから、ref のコミット SHA を返す。作業ツリーを読む場合は SHA を空にする。
func (p *Path) Head(ctx context.Context) (Head, error) {
	if st, err := os.Stat(p.Dir); err != nil || !st.IsDir() {
		return Head{}, fmt.Errorf("ディレクトリがありません: %s", p.Dir)
	}
	if p.Fetch {
		if _, err := p.git(ctx, "fetch", "--quiet"); err != nil {
			return Head{}, err
		}
	}
	if p.Ref == "" {
		return Head{}, nil
	}
	out, err := p.git(ctx, "rev-parse", "--verify", "--end-of-options", p.Ref+"^{commit}")
	if err != nil {
		return Head{}, err
	}
	return Head{SHA: strings.TrimSpace(string(out))}, nil
}

// List はファイルの一覧を返す。ref 指定時は blob SHA を、作業ツリーでは内容の SHA-256 を Hash にする。
// 作業ツリーでは、ロックファイルとして扱うものだけハッシュを計算する。
func (p *Path) List(ctx context.Context, head Head) ([]Lockfile, error) {
	if p.Ref != "" {
		out, err := p.git(ctx, "ls-tree", "-r", "-z", "--full-tree", head.SHA)
		if err != nil {
			return nil, err
		}
		var res []Lockfile
		for _, rec := range strings.Split(string(out), "\x00") {
			meta, file, ok := strings.Cut(rec, "\t")
			if !ok {
				continue
			}
			f := strings.Fields(meta) // mode type sha
			if len(f) != 3 || f[1] != "blob" {
				continue
			}
			res = append(res, Lockfile{Path: cleanRel(file), Hash: f[2]})
		}
		return res, nil
	}

	out, err := p.git(ctx, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var res []Lockfile
	for _, file := range strings.Split(string(out), "\x00") {
		if file == "" || seen[file] {
			continue
		}
		seen[file] = true
		res = append(res, Lockfile{Path: cleanRel(file)})
	}
	return res, nil
}

// HashWorktree は作業ツリーのファイルのハッシュを計算して埋める。ファイルが消えていれば除く。
func (p *Path) HashWorktree(lfs []Lockfile) ([]Lockfile, error) {
	if p.Ref != "" {
		return lfs, nil
	}
	out := lfs[:0]
	for _, lf := range lfs {
		b, err := p.readWorktree(lf.Path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		lf.Hash = "sha256:" + hex.EncodeToString(sum[:])
		out = append(out, lf)
	}
	return out, nil
}

func (p *Path) readWorktree(rel string) ([]byte, error) {
	root, err := os.OpenRoot(p.Dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(filepath.FromSlash(rel))
}

// Read はロックファイルを読む。
func (p *Path) Read(ctx context.Context, lf Lockfile) ([]byte, error) {
	if p.Ref == "" {
		return p.readWorktree(lf.Path)
	}
	return p.git(ctx, "cat-file", "blob", lf.Hash)
}
