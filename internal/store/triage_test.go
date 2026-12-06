package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/thinkAmi/ghsa-watch/internal/store"
	"github.com/thinkAmi/ghsa-watch/internal/store/storetest"
)

func TestSetTriage(t *testing.T) {
	ctx := context.Background()
	st := storetest.Seed(t)
	id := storetest.EntryRepoOnly

	note := "調査を始めた"
	if err := st.SetTriage(ctx, id, "investigating", &note, "agent"); err != nil {
		t.Fatal(err)
	}
	d, err := st.GetEntry(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if d.TriageStatus != "investigating" || d.TriageNote != note || d.TriageBy != "agent" || d.TriageAt == "" {
		t.Fatalf("triage = %q %q %q %q", d.TriageStatus, d.TriageNote, d.TriageBy, d.TriageAt)
	}

	// note が nil なら、メモはそのまま残す。
	if err := st.SetTriage(ctx, id, "affected", nil, "human"); err != nil {
		t.Fatal(err)
	}
	d, _ = st.GetEntry(ctx, id)
	if d.TriageStatus != "affected" || d.TriageNote != note || d.TriageBy != "human" {
		t.Fatalf("triage = %q %q %q", d.TriageStatus, d.TriageNote, d.TriageBy)
	}

	// 空のメモを渡したら消す。
	empty := ""
	if err := st.SetTriage(ctx, id, "affected", &empty, "human"); err != nil {
		t.Fatal(err)
	}
	d, _ = st.GetEntry(ctx, id)
	if d.TriageNote != "" {
		t.Fatalf("note = %q", d.TriageNote)
	}

	if err := st.SetTriage(ctx, id, "fixed", nil, "human"); err == nil {
		t.Error("不正な状態でエラーにならない")
	}
	if err := st.SetTriage(ctx, id, "affected", nil, "bot"); err == nil {
		t.Error("不正な記録者でエラーにならない")
	}
	if err := st.SetTriage(ctx, 999, "affected", nil, "human"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("存在しない ID: err = %v", err)
	}
}

func TestClearTriage(t *testing.T) {
	ctx := context.Background()
	st := storetest.Seed(t)

	cleared, err := st.ClearTriage(ctx, storetest.EntryNotAffected)
	if err != nil || !cleared {
		t.Fatalf("cleared = %v, err = %v", cleared, err)
	}
	d, _ := st.GetEntry(ctx, storetest.EntryNotAffected)
	if d.TriageStatus != "" {
		t.Fatalf("triage = %q", d.TriageStatus)
	}
	cleared, err = st.ClearTriage(ctx, storetest.EntryNotAffected)
	if err != nil || cleared {
		t.Fatalf("2 回目: cleared = %v, err = %v", cleared, err)
	}
	if _, err := st.ClearTriage(ctx, 999); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("存在しない ID: err = %v", err)
	}
}

func TestRepoCounts(t *testing.T) {
	ctx := context.Background()
	st := storetest.Seed(t)
	got, err := st.RepoCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	type c struct {
		folder, repo                                      string
		open, unread, unreadRepoOnly, unreadGlobal, untri int
	}
	want := []c{
		// app_a: #1（未読、repo_only）と #2（既読）。
		{"Rails", "app_a", 2, 1, 1, 0, 2},
		// app_b: #3 は解消済み、#4 は not_affected なので、未対応に数えない。
		{"Rails", "app_b", 0, 0, 0, 0, 0},
		{"Node", "web_c", 1, 1, 0, 1, 1},
	}
	if len(got) != len(want) {
		t.Fatalf("len = %d", len(got))
	}
	for i, w := range want {
		g := got[i]
		gc := c{g.FolderName, g.RepoName, g.Open, g.Unread, g.UnreadRepoOnly, g.UnreadGlobal, g.Untriaged}
		if gc != w {
			t.Errorf("[%d] = %+v, want %+v", i, gc, w)
		}
	}

	// 未判断の件数は triage を記録すると減る。investigating でも未対応のまま。
	if err := st.SetTriage(ctx, storetest.EntryRepoOnly, "investigating", nil, "agent"); err != nil {
		t.Fatal(err)
	}
	got, _ = st.RepoCounts(ctx)
	if got[0].Open != 2 || got[0].Untriaged != 1 || got[0].Unread != 1 {
		t.Errorf("after triage: %+v", got[0])
	}
}

func TestListEntries_Untriaged(t *testing.T) {
	ctx := context.Background()
	st := storetest.Seed(t)
	if err := st.SetTriage(ctx, storetest.EntryRepoOnly, "investigating", nil, "agent"); err != nil {
		t.Fatal(err)
	}
	got, err := st.ListEntries(ctx, store.EntryFilter{Untriaged: true})
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, e := range got {
		ids = append(ids, e.ID)
	}
	if len(ids) != 2 || ids[0] != storetest.EntryRead || ids[1] != storetest.EntryOtherFolder {
		t.Errorf("ids = %v", ids)
	}
}
