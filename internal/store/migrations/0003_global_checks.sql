-- GHSA がグローバル DB にあるかを GitHub の GET /advisories/{ghsa_id} で確かめた結果（docs/design.md §8.2）。
-- OSV の all.zip（RubyGems、npm）に見つからなかったリポジトリ advisory だけを問い合わせる。
-- グローバル DB では別のエコシステム（Maven など）にだけ載っているものを、repo_only と誤判定しないため。
--   in_global_db  1: レビュー済みとして掲載済み。以後は問い合わせない
--                 0: 未掲載（または未レビュー）。1 日に 1 回だけ確かめ直す
--   type          GitHub の advisory の種類（reviewed / unreviewed / malware）。未掲載なら NULL
CREATE TABLE global_checks (
  vuln_id      TEXT PRIMARY KEY,
  in_global_db INTEGER NOT NULL,
  type         TEXT,
  checked_at   TEXT NOT NULL
);
