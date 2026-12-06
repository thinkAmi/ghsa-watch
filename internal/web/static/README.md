# static

`ghsa-watch serve` の画面が使う静的ファイル。`embed` でバイナリに埋め込む（`*.js` と `*.css` だけ。このファイルは埋め込まない）。

## htmx.min.js（同梱している外部のファイル）

実行時に CDN から読み込むと、画面を開くたびに外部へ通信することになる（設計 §11）。そのため、リポジトリに同梱している。

| 項目 | 値 |
|---|---|
| パッケージ | npm の `htmx.org` 2.0.11（取得時点の `latest`） |
| 取得元 | `https://registry.npmjs.org/htmx.org/-/htmx.org-2.0.11.tgz` の `package/dist/htmx.min.js` |
| tarball の integrity | `sha512-Thx/WtpeOQqSrqBCw/A1cwGJGg4UrVa3+sW0GmrM3p4gJgO89ecH4qtbnyzDDWFvBTqjnIMCgELTNt636dtamA==`（npm registry の値と一致することを確認） |
| `htmx.min.js` の SHA-256 | `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717` |
| ライセンス | 0BSD（Zero-Clause BSD）。npm registry の `license` と、tarball の `package/LICENSE` の両方で確認 |
| 開発元 | `https://github.com/bigskysoftware/htmx` |
| 取得日 | 2026-12-06 |

0BSD は、著作権表示やライセンス文を残す義務がない。そのため、ghsa-watch（MIT）のリポジトリやバイナリに、別のライセンス文を置かなくてよい。更新したときは、新しいバージョンのライセンスが変わっていないかを確かめ、変わっていたら、表示の義務に合わせてライセンス文を同梱する。

更新するときは、公開から 2 週間以上たったバージョンを選び、tarball の integrity を npm registry の値と照らし合わせてから置き換え、この表を書き換える。

画面では `htmx-config` で `allowEval: false`、`allowScriptTags: false`、`selfRequestsOnly: true` にしている。`hx-on` と `js:` の式は使わない（Content-Security-Policy で `unsafe-eval` を許していないため）。
