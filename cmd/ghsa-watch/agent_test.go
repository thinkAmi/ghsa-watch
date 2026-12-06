package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkAmi/ghsa-watch/internal/store/storetest"
)

// runCLI は seed 済みの DB に対して CLI を実行する。
func runCLI(t *testing.T, db string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), append(args, "--db", db, "--config", filepath.Join(filepath.Dir(db), "none.toml")), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestTriageCLI(t *testing.T) {
	db := filepath.Join(t.TempDir(), "ghsa-watch.sqlite")
	st := storetest.SeedAt(t, db)
	ctx := context.Background()

	if code, out, errOut := runCLI(t, db, "triage", "set", "1", "--status", "investigating", "--note", "調査中です", "--by", "agent"); code != 0 {
		t.Fatalf("code = %d, out = %s, err = %s", code, out, errOut)
	}
	// --note を省略したら、メモはそのまま残す。
	if code, _, errOut := runCLI(t, db, "triage", "set", "1", "--status", "affected", "--by", "agent"); code != 0 {
		t.Fatalf("code = %d: %s", code, errOut)
	}
	d, err := st.GetEntry(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if d.TriageStatus != "affected" || d.TriageNote != "調査中です" || d.TriageBy != "agent" {
		t.Errorf("triage = %q %q %q", d.TriageStatus, d.TriageNote, d.TriageBy)
	}
	// --by の既定は human。
	runCLI(t, db, "triage", "set", "1", "--status", "wont_fix")
	if d, _ = st.GetEntry(ctx, 1); d.TriageBy != "human" {
		t.Errorf("by = %q", d.TriageBy)
	}
	if code, out, _ := runCLI(t, db, "triage", "clear", "1"); code != 0 || !strings.Contains(out, "消しました") {
		t.Errorf("clear: code = %d, out = %s", code, out)
	}

	for _, args := range [][]string{
		{"triage", "set", "1", "--status", "fixed"},
		{"triage", "set", "1", "--status", "affected", "--by", "bot"},
		{"triage", "set", "--status", "affected"},
		{"triage", "unknown"},
	} {
		if code, _, _ := runCLI(t, db, args...); code != 2 {
			t.Errorf("%v: code = %d, want 2", args, code)
		}
	}
	if code, _, _ := runCLI(t, db, "triage", "set", "999", "--status", "affected"); code != 1 {
		t.Errorf("存在しない ID: code = %d", code)
	}
}

func TestAgentCLI(t *testing.T) {
	db := filepath.Join(t.TempDir(), "ghsa-watch.sqlite")
	storetest.SeedAt(t, db)

	code, out, errOut := runCLI(t, db, "agent", "summary")
	if code != 0 || !strings.Contains(out, "未対応かつ未読: 2 件") {
		t.Errorf("summary: code = %d, out = %s, err = %s", code, out, errOut)
	}
	code, out, _ = runCLI(t, db, "agent", "list", "--unread", "--kind", "repo_only", "--format", "json")
	var l struct {
		Total   int `json:"total"`
		Entries []struct {
			ID int64 `json:"id"`
		} `json:"entries"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &l) != nil || l.Total != 1 || l.Entries[0].ID != 1 {
		t.Errorf("list: code = %d, out = %s", code, out)
	}
	code, out, _ = runCLI(t, db, "agent", "list", "--limit", "1")
	if code != 0 || !strings.Contains(out, "ほか 2 件") {
		t.Errorf("list --limit: code = %d, out = %s", code, out)
	}
	code, out, _ = runCLI(t, db, "agent", "show", "1")
	if code != 0 || strings.Contains(out, "## raw") || !strings.Contains(out, "GHSA-aaaa-aaaa-aaaa") {
		t.Errorf("show: code = %d, out = %s", code, out)
	}
	if code, out, _ = runCLI(t, db, "agent", "show", "1", "--raw"); code != 0 || !strings.Contains(out, "## raw") {
		t.Errorf("show --raw: code = %d, out = %s", code, out)
	}
	if code, _, _ = runCLI(t, db, "agent", "list", "--format", "yaml"); code != 2 {
		t.Errorf("--format yaml: code = %d", code)
	}
	if code, _, _ = runCLI(t, db, "agent", "list", "--repo", "nope"); code != 1 {
		t.Errorf("存在しないリポジトリ: code = %d", code)
	}
}
