// Package agentout は、AI エージェント向けの CLI（ghsa-watch agent）の出力を整形する（設計 §13.2）。
//
// トークンの消費を段階的にするため、一覧は 1 件 1 行の要約にとどめ、詳細は show で個別に返す。
// advisory の生 JSON は、明示したとき（--raw）だけ出力する。
// 状態や種類は、エージェントがそのまま CLI に渡せるよう、コード（repo_only、not_affected など）で出す。
package agentout

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/thinkAmi/ghsa-watch/internal/store"
)

// Format は出力形式。
type Format string

const (
	// Markdown は人と LLM が読みやすい Markdown。
	Markdown Format = "md"
	// JSON は機械処理向けの JSON。
	JSON Format = "json"
)

// ParseFormat は --format の値を読む。
func ParseFormat(s string) (Format, error) {
	switch Format(s) {
	case Markdown, JSON:
		return Format(s), nil
	}
	return "", fmt.Errorf("--format には md か json を指定してください: %q", s)
}

// Summary は agent summary の入力。
type Summary struct {
	Repos    []store.RepoCount
	LastSync *store.SyncRun
}

type summaryJSON struct {
	Unread         int           `json:"unread"`
	UnreadRepoOnly int           `json:"unread_repo_only"`
	UnreadGlobal   int           `json:"unread_global"`
	Open           int           `json:"open"`
	Untriaged      int           `json:"untriaged"`
	Folders        []folderJSON  `json:"folders"`
	LastSync       *lastSyncJSON `json:"last_sync"`
	Next           []string      `json:"next,omitempty"`
}

type folderJSON struct {
	Name      string     `json:"name"`
	Unread    int        `json:"unread"`
	Open      int        `json:"open"`
	Untriaged int        `json:"untriaged"`
	Repos     []repoJSON `json:"repos"`
}

type repoJSON struct {
	Name           string `json:"name"`
	Unread         int    `json:"unread"`
	UnreadRepoOnly int    `json:"unread_repo_only"`
	UnreadGlobal   int    `json:"unread_global"`
	Open           int    `json:"open"`
	Untriaged      int    `json:"untriaged"`
	LastError      string `json:"last_error,omitempty"`
}

type lastSyncJSON struct {
	StartedAt string `json:"started_at"`
	Command   string `json:"command"`
	Result    string `json:"result"`
	Limited   string `json:"limited,omitempty"`
}

func buildSummary(s Summary) summaryJSON {
	out := summaryJSON{Folders: []folderJSON{}}
	idx := map[string]int{}
	for _, r := range s.Repos {
		i, ok := idx[r.FolderName]
		if !ok {
			i = len(out.Folders)
			idx[r.FolderName] = i
			out.Folders = append(out.Folders, folderJSON{Name: r.FolderName, Repos: []repoJSON{}})
		}
		f := &out.Folders[i]
		f.Repos = append(f.Repos, repoJSON{
			Name: r.RepoName, Unread: r.Unread, UnreadRepoOnly: r.UnreadRepoOnly, UnreadGlobal: r.UnreadGlobal,
			Open: r.Open, Untriaged: r.Untriaged, LastError: r.LastError,
		})
		f.Unread += r.Unread
		f.Open += r.Open
		f.Untriaged += r.Untriaged
		out.Unread += r.Unread
		out.UnreadRepoOnly += r.UnreadRepoOnly
		out.UnreadGlobal += r.UnreadGlobal
		out.Open += r.Open
		out.Untriaged += r.Untriaged
	}
	if s.LastSync != nil {
		out.LastSync = &lastSyncJSON{
			StartedAt: s.LastSync.StartedAt, Command: s.LastSync.Command, Result: s.LastSync.Result, Limited: s.LastSync.Limited,
		}
	}
	if out.UnreadRepoOnly > 0 {
		out.Next = append(out.Next, "ghsa-watch agent list --unread --kind repo_only")
	}
	if out.Unread > 0 {
		out.Next = append(out.Next, "ghsa-watch agent list --unread")
	}
	if out.Untriaged > 0 {
		out.Next = append(out.Next, "ghsa-watch agent list --untriaged")
	}
	return out
}

// WriteSummary は未読数などを、フォルダ・リポジトリ・種類別に数行で書く。
func WriteSummary(w io.Writer, f Format, s Summary) error {
	sum := buildSummary(s)
	if f == JSON {
		return writeJSON(w, sum)
	}
	b := &strings.Builder{}
	fmt.Fprintln(b, "# ghsa-watch summary")
	fmt.Fprintln(b)
	fmt.Fprintf(b, "- 未対応かつ未読: %d 件（repo_only %d、global %d）\n", sum.Unread, sum.UnreadRepoOnly, sum.UnreadGlobal)
	fmt.Fprintf(b, "- 未対応: %d 件（triage 未判断 %d 件）\n", sum.Open, sum.Untriaged)
	if sum.LastSync != nil {
		line := fmt.Sprintf("- 最終 sync: %s（%s", localTime(sum.LastSync.StartedAt), sum.LastSync.Result)
		if sum.LastSync.Limited != "" {
			line += "、回数制限で一部省略"
		}
		fmt.Fprintln(b, line+"）")
	} else {
		fmt.Fprintln(b, "- 最終 sync: まだ実行していません")
	}
	for _, fo := range sum.Folders {
		fmt.Fprintf(b, "\n## %s（未読 %d、未対応 %d）\n", fo.Name, fo.Unread, fo.Open)
		var quiet []string
		for _, r := range fo.Repos {
			if r.Open == 0 && r.LastError == "" {
				quiet = append(quiet, r.Name)
				continue
			}
			line := fmt.Sprintf("- %s: 未読 %d（repo_only %d、global %d）、未対応 %d、未判断 %d",
				r.Name, r.Unread, r.UnreadRepoOnly, r.UnreadGlobal, r.Open, r.Untriaged)
			if r.LastError != "" {
				line += "、取得エラー: " + truncate(r.LastError, 80)
			}
			fmt.Fprintln(b, line)
		}
		if len(quiet) > 0 {
			fmt.Fprintf(b, "- 未対応なし: %s\n", strings.Join(quiet, ", "))
		}
	}
	if len(sum.Next) > 0 {
		fmt.Fprintln(b, "\n次: `"+strings.Join(sum.Next, "` / `")+"`")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// List は agent list の入力。Entries は表示する分（--limit 適用後）、Total は条件に合う全件数。
type List struct {
	Entries []store.EntrySummary
	Total   int
	// Conditions は絞り込み条件の説明（例: "未読のみ"）。
	Conditions []string
}

type entryJSON struct {
	ID          int64    `json:"id"`
	Folder      string   `json:"folder"`
	Repo        string   `json:"repo"`
	VulnID      string   `json:"vuln_id"`
	Aliases     []string `json:"aliases,omitempty"`
	Ecosystem   string   `json:"ecosystem"`
	Package     string   `json:"package"`
	Versions    []string `json:"versions"`
	Kind        string   `json:"kind"`
	Status      string   `json:"status"`
	Severity    string   `json:"severity,omitempty"`
	Summary     string   `json:"summary,omitempty"`
	Unread      bool     `json:"unread"`
	Triage      string   `json:"triage,omitempty"`
	Withdrawn   bool     `json:"withdrawn,omitempty"`
	Patched     string   `json:"patched,omitempty"`
	PublishedAt string   `json:"published_at,omitempty"`
	FirstSeenAt string   `json:"first_seen_at"`
	UpdatedAt   string   `json:"updated_at"`
	ResolvedAt  string   `json:"resolved_at,omitempty"`
}

func toEntryJSON(e store.EntrySummary) entryJSON {
	return entryJSON{
		ID: e.ID, Folder: e.FolderName, Repo: e.RepoName, VulnID: e.VulnID, Aliases: splitComma(e.Aliases),
		Ecosystem: e.Ecosystem, Package: e.PackageName, Versions: nonNil(splitComma(e.Versions)),
		Kind: e.Kind, Status: e.Status, Severity: e.Severity, Summary: e.Summary, Unread: e.Unread,
		Triage: e.TriageStatus, Withdrawn: e.Withdrawn, Patched: e.Patched, PublishedAt: e.PublishedAt,
		FirstSeenAt: e.FirstSeenAt, UpdatedAt: e.UpdatedAt, ResolvedAt: e.ResolvedAt,
	}
}

// WriteList はエントリを 1 件 1 行で書く。
func WriteList(w io.Writer, f Format, l List) error {
	if f == JSON {
		out := struct {
			Total   int         `json:"total"`
			Shown   int         `json:"shown"`
			Entries []entryJSON `json:"entries"`
		}{Total: l.Total, Shown: len(l.Entries), Entries: []entryJSON{}}
		for _, e := range l.Entries {
			out.Entries = append(out.Entries, toEntryJSON(e))
		}
		return writeJSON(w, out)
	}
	b := &strings.Builder{}
	title := fmt.Sprintf("# エントリ %d 件", l.Total)
	if len(l.Conditions) > 0 {
		title += "（" + strings.Join(l.Conditions, "、") + "）"
	}
	fmt.Fprintln(b, title)
	if l.Total == 0 {
		_, err := io.WriteString(w, b.String())
		return err
	}
	fmt.Fprintln(b)
	fmt.Fprintln(b, "形式: #ID リポジトリ | パッケージ バージョン | advisory | 深刻度 | 状態 | 修正済み | 概要")
	for _, e := range l.Entries {
		fmt.Fprintln(b, listLine(e))
	}
	if rest := l.Total - len(l.Entries); rest > 0 {
		fmt.Fprintf(b, "\n…ほか %d 件（--limit で増やせます）\n", rest)
	}
	fmt.Fprintln(b, "\n詳細: `ghsa-watch agent show <ID>`")
	_, err := io.WriteString(w, b.String())
	return err
}

func listLine(e store.EntrySummary) string {
	sev := e.Severity
	if sev == "" {
		sev = "unknown"
	}
	patched := e.Patched
	if patched == "" {
		patched = "-"
	}
	return fmt.Sprintf("- #%d %s | %s %s | %s | %s | %s | %s | %s",
		e.ID, e.RepoName, e.PackageName, e.Versions, e.VulnID, sev, strings.Join(states(e), ","), patched, truncate(e.Summary, 80))
}

// states はエントリの状態を、コードの並びで返す（例: open,repo_only,unread,triage=affected）。
func states(e store.EntrySummary) []string {
	s := []string{e.Status, e.Kind}
	if e.Unread {
		s = append(s, "unread")
	}
	if e.Withdrawn {
		s = append(s, "withdrawn")
	}
	if e.TriageStatus != "" {
		s = append(s, "triage="+e.TriageStatus)
	}
	return s
}

type showJSON struct {
	entryJSON
	VulnerableRange string          `json:"vulnerable_range,omitempty"`
	ModifiedAt      string          `json:"modified_at,omitempty"`
	Source          string          `json:"source"`
	SourceRepo      string          `json:"source_repo,omitempty"`
	URL             string          `json:"url"`
	Details         string          `json:"details,omitempty"`
	TriageDetail    *triageJSON     `json:"triage_detail"`
	Locations       []locationJSON  `json:"locations"`
	Events          []eventJSON     `json:"events"`
	Raw             json.RawMessage `json:"raw,omitempty"`
}

type triageJSON struct {
	Status string `json:"status"`
	Note   string `json:"note,omitempty"`
	By     string `json:"by"`
	At     string `json:"at"`
}

type locationJSON struct {
	Manifest string `json:"manifest"`
	Version  string `json:"version"`
	Affected bool   `json:"affected"`
}

type eventJSON struct {
	Event  string `json:"event"`
	Detail string `json:"detail,omitempty"`
	At     string `json:"at"`
}

// WriteShow はエントリの詳細（本文、影響範囲、修正済みバージョン、場所、イベント、triage）を書く。
// raw が true のときだけ、advisory の生 JSON も書く。
func WriteShow(w io.Writer, f Format, d *store.EntryDetail, raw bool) error {
	if f == JSON {
		out := showJSON{
			entryJSON: toEntryJSON(d.EntrySummary), VulnerableRange: d.VulnerableRange, ModifiedAt: d.ModifiedAt,
			Source: d.Source, SourceRepo: d.RepoFullName, URL: d.AdvisoryURL(), Details: d.Details,
			Locations: []locationJSON{}, Events: []eventJSON{},
		}
		if d.TriageStatus != "" {
			out.TriageDetail = &triageJSON{Status: d.TriageStatus, Note: d.TriageNote, By: d.TriageBy, At: d.TriageAt}
		}
		for _, l := range d.Locations {
			out.Locations = append(out.Locations, locationJSON{l.ManifestPath, l.Version, l.Affected})
		}
		for _, ev := range d.Events {
			out.Events = append(out.Events, eventJSON{ev.Event, ev.Detail, ev.At})
		}
		if raw && json.Valid([]byte(d.RawJSON)) {
			out.Raw = json.RawMessage(d.RawJSON)
		}
		return writeJSON(w, out)
	}

	b := &strings.Builder{}
	fmt.Fprintf(b, "# #%d %s %s（%s / %s）\n\n", d.ID, d.VulnID, d.PackageName, d.FolderName, d.RepoName)
	if d.Summary != "" {
		fmt.Fprintf(b, "%s\n\n", strings.TrimSpace(d.Summary))
	}
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(b, "- %s: %s\n", k, v)
		}
	}
	row("package", d.Ecosystem+" "+d.PackageName)
	row("versions", strings.ReplaceAll(d.Versions, ",", ", "))
	row("vulnerable_range", d.VulnerableRange)
	row("patched", d.Patched)
	row("severity", d.Severity)
	row("state", strings.Join(states(d.EntrySummary), ","))
	row("aliases", strings.ReplaceAll(d.Aliases, ",", ", "))
	if d.Source == "repo_advisory" {
		row("source", "repo_advisory（"+d.RepoFullName+"。グローバル DB に未掲載なら kind=repo_only）")
	} else {
		row("source", d.Source)
	}
	row("url", d.AdvisoryURL())
	row("published", localTime(d.PublishedAt))
	row("modified", localTime(d.ModifiedAt))
	row("first_seen", localTime(d.FirstSeenAt))
	row("resolved", localTime(d.ResolvedAt))

	fmt.Fprintln(b, "\n## triage")
	if d.TriageStatus == "" {
		fmt.Fprintln(b, "- なし（未判断）")
	} else {
		fmt.Fprintf(b, "- %s（by %s、%s）\n", d.TriageStatus, d.TriageBy, localTime(d.TriageAt))
		if d.TriageNote != "" {
			fmt.Fprintf(b, "- note: %s\n", d.TriageNote)
		}
	}

	fmt.Fprintln(b, "\n## locations")
	for _, l := range d.Locations {
		aff := "affected"
		if !l.Affected {
			aff = "not affected"
		}
		fmt.Fprintf(b, "- %s: %s %s（%s）\n", l.ManifestPath, d.PackageName, l.Version, aff)
	}
	if len(d.Events) > 0 {
		fmt.Fprintln(b, "\n## events")
		for _, ev := range d.Events {
			fmt.Fprintf(b, "- %s %s %s\n", localTime(ev.At), ev.Event, ev.Detail)
		}
	}
	if s := strings.TrimSpace(d.Details); s != "" {
		fmt.Fprintf(b, "\n## details\n\n%s\n", s)
	}
	if raw {
		fmt.Fprintf(b, "\n## raw\n\n```json\n%s\n```\n", d.RawJSON)
	}
	fmt.Fprintf(b, "\n記録: `ghsa-watch triage set %d --status <investigating|affected|not_affected|wont_fix> --note \"...\" --by agent`\n", d.ID)
	_, err := io.WriteString(w, b.String())
	return err
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func splitComma(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func truncate(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// localTime は DB の時刻（UTC、RFC 3339）を、ローカル時刻の "2006-01-02 15:04" にする。
func localTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.Local().Format("2006-01-02 15:04")
}
