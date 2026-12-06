package web

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/store"
)

// scope は中央の一覧に出す範囲（フォルダ、リポジトリ、未対応のみかすべてか、DB 未掲載だけか）。URL のクエリで持つ。
type scope struct {
	Folder string
	Repo   string
	// All なら解消済みと triage 済み（影響なし・対応しない）も表示する。既定は未対応のみ（設計 §12.4）。
	All bool
	// RepoOnly なら、グローバル DB 未掲載（repo_only）のエントリだけを表示する。
	RepoOnly bool
}

func scopeFrom(r *http.Request) scope {
	q := r.URL.Query()
	sc := scope{Folder: q.Get("folder"), Repo: q.Get("repo"), All: q.Get("all") == "1", RepoOnly: q.Get("kind") == "repo_only"}
	if sc.Repo != "" {
		sc.Folder = ""
	}
	return sc
}

func (sc scope) values() url.Values {
	v := url.Values{}
	if sc.Repo != "" {
		v.Set("repo", sc.Repo)
	} else if sc.Folder != "" {
		v.Set("folder", sc.Folder)
	}
	if sc.All {
		v.Set("all", "1")
	}
	if sc.RepoOnly {
		v.Set("kind", "repo_only")
	}
	return v
}

// at は、表示の条件（未対応のみかすべてか、DB 未掲載だけか）を保ったまま、範囲を folder / repo に変える。
func (sc scope) at(folder, repo string) scope {
	sc.Folder, sc.Repo = folder, repo
	return sc
}

// url は path に範囲のクエリを付ける。extra は "key", "value" の並び。
func (sc scope) url(path string, extra ...string) string {
	v := sc.values()
	for i := 0; i+1 < len(extra); i += 2 {
		v.Set(extra[i], extra[i+1])
	}
	if len(v) == 0 {
		return path
	}
	return path + "?" + v.Encode()
}

func (sc scope) filter() store.EntryFilter {
	f := store.EntryFilter{Repo: sc.Repo, Folder: sc.Folder, IncludeResolved: sc.All, IncludeTriaged: sc.All}
	if sc.RepoOnly {
		f.Kind = "repo_only"
	}
	return f
}

func (sc scope) title() string {
	switch {
	case sc.Repo != "":
		return sc.Repo
	case sc.Folder != "":
		return sc.Folder
	}
	return "すべて"
}

// --- 左のツリー ---

type treeView struct {
	OOB        bool
	RefreshURL string
	All        navLink
	Folders    []folderView
}

type folderView struct {
	Link  navLink
	Repos []navLink
}

// navLink は左のツリーの 1 項目。
type navLink struct {
	URL, Class, Label, Error string
	Active                   bool
	// Unread は未対応かつ未読の数、RepoOnly はそのうち DB 未掲載（repo_only）の数。
	Unread, RepoOnly int
}

func (n *navLink) add(c store.RepoCount) {
	n.Unread += c.Unread
	n.RepoOnly += c.UnreadRepoOnly
}

func (s *Server) buildTree(ctx context.Context, sc scope) (treeView, error) {
	counts, err := s.opt.Store.RepoCounts(ctx)
	if err != nil {
		return treeView{}, err
	}
	t := treeView{
		RefreshURL: sc.url("/ui/tree"),
		All: navLink{
			URL: sc.at("", "").url("/"), Class: "node all", Label: "すべて",
			Active: sc.Folder == "" && sc.Repo == "",
		},
	}
	idx := map[string]int{}
	for _, c := range counts {
		i, ok := idx[c.FolderName]
		if !ok {
			i = len(t.Folders)
			idx[c.FolderName] = i
			t.Folders = append(t.Folders, folderView{Link: navLink{
				URL: sc.at(c.FolderName, "").url("/"), Class: "node folder-node", Label: c.FolderName,
				Active: sc.Repo == "" && sc.Folder == c.FolderName,
			}})
		}
		f := &t.Folders[i]
		r := navLink{
			URL: sc.at("", c.RepoName).url("/"), Class: "node repo-node", Label: c.RepoName,
			Active: sc.Repo == c.RepoName, Error: c.LastError,
		}
		r.add(c)
		f.Repos = append(f.Repos, r)
		f.Link.add(c)
		t.All.add(c)
	}
	return t, nil
}

// --- 中央の一覧 ---

type listView struct {
	OOB         bool
	Title       string
	All         bool
	RepoOnly    bool
	RefreshURL  string
	OpenURL     string // 「未対応のみ」に切り替える
	AllURL      string // 「すべて」に切り替える
	RepoOnlyURL string // 「DB 未掲載のみ」を切り替える
	ReadAllURL  string
	Rows        []rowView
	UnreadCount int
	NotFound    bool
}

type rowView struct {
	store.EntrySummary
	OOB       bool
	ShowRepo  bool
	Selected  bool
	PageURL   string
	DetailURL string
}

func newRow(e store.EntrySummary, sc scope) rowView {
	id := strconv.FormatInt(e.ID, 10)
	return rowView{
		EntrySummary: e,
		ShowRepo:     sc.Repo == "",
		PageURL:      sc.url("/", "entry", id),
		DetailURL:    sc.url("/ui/entries/" + id),
	}
}

func (s *Server) buildList(ctx context.Context, sc scope) (listView, error) {
	l := listView{
		Title:      sc.title(),
		All:        sc.All,
		RepoOnly:   sc.RepoOnly,
		RefreshURL: sc.url("/ui/list"),
		ReadAllURL: sc.url("/ui/read-all"),
	}
	open, all, ro := sc, sc, sc
	open.All, all.All, ro.RepoOnly = false, true, !sc.RepoOnly
	l.OpenURL, l.AllURL, l.RepoOnlyURL = open.url("/"), all.url("/"), ro.url("/")
	if sc.Repo != "" {
		ok, err := s.opt.Store.RepoExists(ctx, sc.Repo)
		if err != nil {
			return l, err
		}
		l.NotFound = !ok
	}
	entries, err := s.opt.Store.ListEntries(ctx, sc.filter())
	if err != nil {
		return l, err
	}
	for _, e := range entries {
		l.Rows = append(l.Rows, newRow(e, sc))
		if isUnreadCounted(e) {
			l.UnreadCount++
		}
	}
	return l, nil
}

// isUnreadCounted は未読数に数えるか（未対応かつ未読。設計 §12.4）。
func isUnreadCounted(e store.EntrySummary) bool {
	return e.Unread && e.Status == "open" && !triagedOut(e.TriageStatus)
}

func triagedOut(status string) bool { return status == "not_affected" || status == "wont_fix" }

// --- 右の詳細 ---

type detailView struct {
	*store.EntryDetail
	Scope       scope
	UnreadURL   string
	AdvisoryURL string
}

func newDetail(d *store.EntryDetail, sc scope) detailView {
	id := strconv.FormatInt(d.ID, 10)
	return detailView{
		EntryDetail: d,
		Scope:       sc,
		UnreadURL:   sc.url("/ui/entries/" + id + "/unread"),
		AdvisoryURL: d.AdvisoryURL(),
	}
}

// --- テンプレートの関数 ---

var triageLabels = map[string]string{
	"investigating": "調査中",
	"affected":      "影響あり",
	"not_affected":  "影響なし",
	"wont_fix":      "対応しない",
}

var eventLabels = map[string]string{
	"created":     "新着",
	"promoted":    "DB 掲載",
	"reopened":    "再発",
	"severity_up": "深刻度↑",
	"withdrawn":   "取り下げ",
	"resolved":    "解消",
	"updated":     "更新",
}

var funcs = template.FuncMap{
	"localTime": func(s string) string { return formatLocal(s, "2006-01-02 15:04") },
	"localDate": func(s string) string { return formatLocal(s, "2006-01-02") },
	"triageLabel": func(s string) string {
		if l, ok := triageLabels[s]; ok {
			return l
		}
		return s
	},
	"eventLabel": func(s string) string {
		if l, ok := eventLabels[s]; ok {
			return l
		}
		return s
	},
	"commaSpace": func(s string) string { return strings.ReplaceAll(s, ",", ", ") },
	// rowClass は §12.4 の表示ルールのクラス（未読・既読、解消済み、triage 済み）。
	"rowClass": func(e store.EntrySummary) string {
		c := []string{"read"}
		if e.Unread {
			c[0] = "unread"
		}
		switch {
		case e.Status == "resolved":
			c = append(c, "resolved")
		case triagedOut(e.TriageStatus):
			c = append(c, "muted")
		}
		return strings.Join(c, " ")
	},
	"severityClass": func(s string) string {
		switch s {
		case "critical", "high":
			return "sev-high"
		case "moderate", "medium":
			return "sev-moderate"
		case "low":
			return "sev-low"
		}
		return "sev-unknown"
	},
}

func formatLocal(s, layout string) string {
	if s == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.Local().Format(layout)
}
