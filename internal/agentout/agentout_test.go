package agentout_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thinkAmi/ghsa-watch/internal/agentout"
	"github.com/thinkAmi/ghsa-watch/internal/store"
	"github.com/thinkAmi/ghsa-watch/internal/store/storetest"
)

func TestParseFormat(t *testing.T) {
	for _, s := range []string{"md", "json"} {
		if _, err := agentout.ParseFormat(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	if _, err := agentout.ParseFormat("yaml"); err == nil {
		t.Error("yaml でエラーにならない")
	}
}

func TestWriteSummary(t *testing.T) {
	ctx := context.Background()
	st := storetest.Seed(t)
	counts, err := st.RepoCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in := agentout.Summary{Repos: counts}

	var md bytes.Buffer
	if err := agentout.WriteSummary(&md, agentout.Markdown, in); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"未対応かつ未読: 2 件（repo_only 1、global 1）",
		"## Rails（未読 1、未対応 2）",
		"- app_a: 未読 1（repo_only 1、global 0）、未対応 2、未判断 2",
		"- 未対応なし: app_b",
		"ghsa-watch agent list --unread --kind repo_only",
	} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("md に %q がない:\n%s", want, md.String())
		}
	}

	var js bytes.Buffer
	if err := agentout.WriteSummary(&js, agentout.JSON, in); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Unread  int `json:"unread"`
		Folders []struct {
			Name  string `json:"name"`
			Repos []struct {
				Name   string `json:"name"`
				Unread int    `json:"unread"`
			} `json:"repos"`
		} `json:"folders"`
		LastSync *struct{} `json:"last_sync"`
	}
	if err := json.Unmarshal(js.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Unread != 2 || len(got.Folders) != 2 || got.Folders[1].Name != "Node" || got.Folders[1].Repos[0].Unread != 1 || got.LastSync != nil {
		t.Errorf("json = %s", js.String())
	}
}

func TestWriteList(t *testing.T) {
	ctx := context.Background()
	st := storetest.Seed(t)
	entries, err := st.ListEntries(ctx, store.EntryFilter{UnreadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	l := agentout.List{Entries: entries[:1], Total: len(entries), Conditions: []string{"未読のみ"}}

	var md bytes.Buffer
	if err := agentout.WriteList(&md, agentout.Markdown, l); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# エントリ 2 件（未読のみ）",
		"- #1 app_a | rack 3.0.9 | GHSA-aaaa-aaaa-aaaa | high | open,repo_only,unread | 3.1.9 | rack のヘッダー処理の不具合",
		"…ほか 1 件",
	} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("md に %q がない:\n%s", want, md.String())
		}
	}

	var js bytes.Buffer
	if err := agentout.WriteList(&js, agentout.JSON, l); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Total   int `json:"total"`
		Shown   int `json:"shown"`
		Entries []struct {
			ID       int64    `json:"id"`
			Kind     string   `json:"kind"`
			Versions []string `json:"versions"`
			Aliases  []string `json:"aliases"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(js.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Total != 2 || got.Shown != 1 || got.Entries[0].Kind != "repo_only" || got.Entries[0].Versions[0] != "3.0.9" || got.Entries[0].Aliases[0] != "CVE-2026-0001" {
		t.Errorf("json = %s", js.String())
	}
}

func TestWriteShow(t *testing.T) {
	ctx := context.Background()
	st := storetest.Seed(t)
	d, err := st.GetEntry(ctx, storetest.EntryNotAffected)
	if err != nil {
		t.Fatal(err)
	}

	var md bytes.Buffer
	if err := agentout.WriteShow(&md, agentout.Markdown, d, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# #4 GHSA-dddd-dddd-dddd nanoid（Rails / app_b）",
		"- not_affected（by human",
		"- note: 該当機能を使っていない",
		"- frontend/yarn.lock: nanoid 3.3.6（affected）",
		"https://github.com/advisories/GHSA-dddd-dddd-dddd",
		"ghsa-watch triage set 4 ",
	} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("md に %q がない:\n%s", want, md.String())
		}
	}
	if strings.Contains(md.String(), "## raw") {
		t.Error("--raw なしで生 JSON が出ている")
	}

	// 生 JSON は raw のときだけ。
	for _, raw := range []bool{false, true} {
		var js bytes.Buffer
		if err := agentout.WriteShow(&js, agentout.JSON, d, raw); err != nil {
			t.Fatal(err)
		}
		var got map[string]json.RawMessage
		if err := json.Unmarshal(js.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if _, ok := got["raw"]; ok != raw {
			t.Errorf("raw=%v: raw の有無 = %v", raw, ok)
		}
		if !strings.Contains(string(got["triage_detail"]), `"by": "human"`) {
			t.Errorf("triage_detail = %s", got["triage_detail"])
		}
	}

	var md2 bytes.Buffer
	d1, _ := st.GetEntry(ctx, storetest.EntryRepoOnly)
	if err := agentout.WriteShow(&md2, agentout.Markdown, d1, true); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"- なし（未判断）", "## raw", "rack/rack/security/advisories"} {
		if !strings.Contains(md2.String(), want) {
			t.Errorf("md に %q がない:\n%s", want, md2.String())
		}
	}
}
