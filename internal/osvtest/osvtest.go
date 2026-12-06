// Package osvtest はテスト用の OSV レコードと all.zip を作る。
package osvtest

import (
	"archive/zip"
	"bytes"
	"encoding/json"
)

// Vuln はテスト用の OSV レコードの材料。
type Vuln struct {
	ID         string
	Ecosystem  string
	Package    string
	Introduced string // 空なら "0"
	Fixed      string // 空なら修正なし
	Severity   string // HIGH など
	Withdrawn  string // RFC 3339。空なら取り下げなし
	Summary    string
	Published  string // RFC 3339。空なら 2026-10-01T00:00:00Z
}

// JSON は OSV の JSON を返す。
func (v Vuln) JSON() []byte {
	published := v.Published
	if published == "" {
		published = "2026-10-01T00:00:00Z"
	}
	intro := v.Introduced
	if intro == "" {
		intro = "0"
	}
	events := []map[string]string{{"introduced": intro}}
	if v.Fixed != "" {
		events = append(events, map[string]string{"fixed": v.Fixed})
	}
	rec := map[string]any{
		"schema_version": "1.6.0",
		"id":             v.ID,
		"modified":       "2026-11-01T00:00:00Z",
		"published":      published,
		"aliases":        []string{"CVE-2026-" + v.ID[len(v.ID)-4:]},
		"summary":        v.Summary,
		"details":        "details of " + v.ID,
		"affected": []any{map[string]any{
			"package": map[string]string{"ecosystem": v.Ecosystem, "name": v.Package},
			"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": events}},
		}},
	}
	if v.Severity != "" {
		rec["database_specific"] = map[string]any{"severity": v.Severity}
	}
	if v.Withdrawn != "" {
		rec["withdrawn"] = v.Withdrawn
	}
	b, err := json.Marshal(rec)
	if err != nil {
		panic(err)
	}
	return b
}

// Zip は all.zip の中身を作る。
func Zip(vulns ...Vuln) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, v := range vulns {
		w, err := zw.Create(v.ID + ".json")
		if err != nil {
			panic(err)
		}
		w.Write(v.JSON())
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}
