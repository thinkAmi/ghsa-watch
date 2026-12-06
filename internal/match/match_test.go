package match_test

import (
	"context"
	"testing"

	"github.com/thinkAmi/ghsa-watch/internal/advisory"
	"github.com/thinkAmi/ghsa-watch/internal/config"
	"github.com/thinkAmi/ghsa-watch/internal/inventory"
	"github.com/thinkAmi/ghsa-watch/internal/match"
	"github.com/thinkAmi/ghsa-watch/internal/osvtest"
	"github.com/thinkAmi/ghsa-watch/internal/store"
)

type fixture struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	repoID int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := &config.Config{Folders: []config.Folder{{Name: "F", Repos: []config.Repo{{GitHub: "o/app"}}}}}
	if _, err := st.ApplyConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	repos, err := st.Repos(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, ctx: ctx, st: st, repoID: repos[0].ID}
}

func (f *fixture) manifest(path string, deps ...inventory.Dep) {
	f.t.Helper()
	if err := f.st.ReplaceManifest(f.ctx, f.repoID, path, inventory.EcosystemRubyGems, "h", deps); err != nil {
		f.t.Fatal(err)
	}
}

func gem(name, version string) inventory.Dep {
	return inventory.Dep{Ecosystem: inventory.EcosystemRubyGems, Name: name, Version: version, IsPublic: true}
}

func (f *fixture) advisories(vulns ...osvtest.Vuln) {
	f.t.Helper()
	pkgs, err := f.st.PackagesInUse(f.ctx, inventory.EcosystemRubyGems)
	if err != nil {
		f.t.Fatal(err)
	}
	byName := map[string]int64{}
	var ids []int64
	for _, p := range pkgs {
		byName[p.Name] = p.ID
		ids = append(ids, p.ID)
	}
	var advs []store.Advisory
	for _, v := range vulns {
		a, err := advisory.ParseOSV(v.JSON(), inventory.EcosystemRubyGems, byName)
		if err != nil {
			f.t.Fatal(err)
		}
		advs = append(advs, a)
	}
	if err := f.st.SaveOSVAdvisories(f.ctx, advs, ids, "v"); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) run(dryRun bool) match.Result {
	f.t.Helper()
	res, err := match.Run(f.ctx, f.st, nil, dryRun)
	if err != nil {
		f.t.Fatal(err)
	}
	return res
}

func (f *fixture) entries() []store.EntrySummary {
	f.t.Helper()
	es, err := f.st.ListEntries(f.ctx, store.EntryFilter{IncludeResolved: true, IncludeTriaged: true})
	if err != nil {
		f.t.Fatal(err)
	}
	return es
}

func (f *fixture) only() store.EntrySummary {
	f.t.Helper()
	es := f.entries()
	if len(es) != 1 {
		f.t.Fatalf("エントリ数 = %d, want 1: %+v", len(es), es)
	}
	return es[0]
}

func events(r match.Result) []string {
	var out []string
	for _, c := range r.Changes {
		out = append(out, c.Event)
	}
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

var rackVuln = osvtest.Vuln{ID: "GHSA-aaaa-bbbb-0001", Ecosystem: "RubyGems", Package: "rack", Introduced: "3.0.0", Fixed: "3.1.9", Severity: "MODERATE", Summary: "rack bug"}

func TestLifecycle(t *testing.T) {
	f := newFixture(t)
	f.manifest("Gemfile.lock", gem("rack", "3.0.9"), gem("rails", "7.1.0"))
	f.manifest("sub/Gemfile.lock", gem("rack", "3.0.9"))
	f.advisories(rackVuln)

	// ドライランでは作らない
	if got := events(f.run(true)); !equal(got, []string{"created"}) {
		t.Fatalf("dry-run events = %v", got)
	}
	if n := len(f.entries()); n != 0 {
		t.Fatalf("ドライランでエントリができました: %d", n)
	}

	// 新たに該当した → 作成（未読）
	if got := events(f.run(false)); !equal(got, []string{"created"}) {
		t.Fatalf("events = %v", got)
	}
	e := f.only()
	if e.Status != "open" || !e.Unread || e.Kind != "global" || e.Severity != "moderate" || e.Versions != "3.0.9" {
		t.Fatalf("entry = %+v", e)
	}
	if err := f.st.MarkRead(f.ctx, []int64{e.ID}, false); err != nil {
		t.Fatal(err)
	}

	// 変化なし
	if got := events(f.run(false)); len(got) != 0 {
		t.Fatalf("events = %v", got)
	}

	// 片方のマニフェストだけ修正 → まだ open、既読のまま
	f.manifest("Gemfile.lock", gem("rack", "3.1.9"), gem("rails", "7.1.0"))
	if got := events(f.run(false)); !equal(got, []string{"updated"}) {
		t.Fatalf("events = %v", got)
	}
	if e := f.only(); e.Status != "open" || e.Unread {
		t.Fatalf("entry = %+v", e)
	}

	// すべての場所で修正 → resolved、既読はそのまま
	f.manifest("sub/Gemfile.lock", gem("rack", "3.2.0"))
	res := f.run(false)
	if got := events(res); !equal(got, []string{"resolved"}) {
		t.Fatalf("events = %v", got)
	}
	if want := "rack 3.0.9 → 3.2.0（sub/Gemfile.lock）"; res.Changes[0].Detail != want {
		t.Errorf("detail = %q, want %q", res.Changes[0].Detail, want)
	}
	if e := f.only(); e.Status != "resolved" || e.Unread || e.ResolvedAt == "" {
		t.Fatalf("entry = %+v", e)
	}
	// 既定の一覧には出ない
	if es, _ := f.st.ListEntries(f.ctx, store.EntryFilter{}); len(es) != 0 {
		t.Errorf("解消済みが一覧に出ました: %+v", es)
	}

	// 該当しない状態から該当する状態に戻った → reopened、未読に戻す
	f.manifest("sub/Gemfile.lock", gem("rack", "3.0.1"))
	if got := events(f.run(false)); !equal(got, []string{"reopened"}) {
		t.Fatalf("events = %v", got)
	}
	e = f.only()
	if e.Status != "open" || !e.Unread || e.ResolvedAt != "" {
		t.Fatalf("entry = %+v", e)
	}
	f.st.MarkRead(f.ctx, []int64{e.ID}, false)

	// 深刻度が上がった → 未読に戻す
	up := rackVuln
	up.Severity = "CRITICAL"
	f.advisories(up)
	if got := events(f.run(false)); !equal(got, []string{"severity_up"}) {
		t.Fatalf("events = %v", got)
	}
	if e := f.only(); !e.Unread || e.Severity != "critical" {
		t.Fatalf("entry = %+v", e)
	}
	f.st.MarkRead(f.ctx, []int64{e.ID}, false)

	// 取り下げ → 未読に戻す（1 回だけ）
	wd := up
	wd.Withdrawn = "2026-12-01T00:00:00Z"
	f.advisories(wd)
	if got := events(f.run(false)); !equal(got, []string{"withdrawn"}) {
		t.Fatalf("events = %v", got)
	}
	if e := f.only(); !e.Unread || !e.Withdrawn {
		t.Fatalf("entry = %+v", e)
	}
	if got := events(f.run(false)); len(got) != 0 {
		t.Fatalf("取り下げを 2 回知らせました: %v", got)
	}

	// 依存から外れた → resolved
	f.manifest("sub/Gemfile.lock", gem("puma", "6.0.0"))
	f.manifest("Gemfile.lock", gem("rails", "7.1.0"))
	if got := events(f.run(false)); !equal(got, []string{"resolved"}) {
		t.Fatalf("events = %v", got)
	}
	if e := f.only(); e.Status != "resolved" {
		t.Fatalf("entry = %+v", e)
	}

	d, err := f.st.GetEntry(f.ctx, e.ID)
	if err != nil {
		t.Fatal(err)
	}
	var evs []string
	for _, ev := range d.Events {
		evs = append(evs, ev.Event)
	}
	want := []string{"created", "updated", "resolved", "reopened", "severity_up", "withdrawn", "resolved"}
	if !equal(evs, want) {
		t.Errorf("entry_events = %v, want %v", evs, want)
	}
}

func TestNotAffectedAndWithdrawnAreNotCreated(t *testing.T) {
	f := newFixture(t)
	f.manifest("Gemfile.lock", gem("rack", "3.1.9"), gem("puma", "5.0.0"))
	withdrawn := osvtest.Vuln{ID: "GHSA-aaaa-bbbb-0002", Ecosystem: "RubyGems", Package: "puma", Severity: "HIGH", Withdrawn: "2026-12-01T00:00:00Z"}
	f.advisories(rackVuln, withdrawn)
	if got := events(f.run(false)); len(got) != 0 {
		t.Fatalf("events = %v", got)
	}
}

func TestEntriesArePerRepo(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := &config.Config{Folders: []config.Folder{{Name: "F", Repos: []config.Repo{{GitHub: "o/a"}, {GitHub: "o/b"}}}}}
	if _, err := st.ApplyConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	repos, _ := st.Repos(ctx)
	for _, r := range repos {
		if err := st.ReplaceManifest(ctx, r.ID, "Gemfile.lock", inventory.EcosystemRubyGems, "h", []inventory.Dep{gem("rack", "3.0.9")}); err != nil {
			t.Fatal(err)
		}
	}
	f := &fixture{t: t, ctx: ctx, st: st}
	f.advisories(rackVuln)
	f.run(false)
	es := f.entries()
	if len(es) != 2 || es[0].RepoName == es[1].RepoName {
		t.Fatalf("entries = %+v", es)
	}
	// 片方だけ既読にしても、もう片方は未読のまま
	st.MarkRead(ctx, []int64{es[0].ID}, false)
	unread, _ := st.ListEntries(ctx, store.EntryFilter{UnreadOnly: true})
	if len(unread) != 1 || unread[0].ID != es[1].ID {
		t.Fatalf("unread = %+v", unread)
	}

	// 設定ファイルからリポジトリを外すと、エントリごと消える
	cfg.Folders[0].Repos = cfg.Folders[0].Repos[:1]
	removed, err := st.ApplyConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != "b" {
		t.Fatalf("removed = %v", removed)
	}
	if es := f.entries(); len(es) != 1 {
		t.Fatalf("entries = %+v", es)
	}
}

func TestListOrdersByPublishedWithinSameUpdate(t *testing.T) {
	f := newFixture(t)
	f.manifest("Gemfile.lock", gem("rack", "3.0.9"), gem("puma", "5.0.0"), gem("nokogiri", "1.0.0"))
	f.advisories(
		osvtest.Vuln{ID: "GHSA-old0-0000-0001", Ecosystem: "RubyGems", Package: "rack", Published: "2020-01-01T00:00:00Z"},
		osvtest.Vuln{ID: "GHSA-new0-0000-0002", Ecosystem: "RubyGems", Package: "puma", Published: "2026-12-03T23:55:28Z"},
		osvtest.Vuln{ID: "GHSA-mid0-0000-0003", Ecosystem: "RubyGems", Package: "nokogiri", Published: "2023-06-01T00:00:00Z"},
	)
	f.run(false)
	es, err := f.st.ListEntries(f.ctx, store.EntryFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range es {
		got = append(got, e.VulnID)
	}
	want := []string{"GHSA-new0-0000-0002", "GHSA-mid0-0000-0003", "GHSA-old0-0000-0001"}
	if !equal(got, want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
	if es[0].PublishedAt != "2026-12-03T23:55:28Z" {
		t.Errorf("published = %q", es[0].PublishedAt)
	}
}
