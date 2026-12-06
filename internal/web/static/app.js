// ghsa-watch serve の画面の小さな補助（選択中の行の表示、j / k での移動、エラーの表示）。
// htmx の設定で eval を禁じているので、振る舞いはここにまとめる。
(function () {
  "use strict";

  function rows() {
    return Array.prototype.slice.call(document.querySelectorAll("#list .row"));
  }

  function select(row) {
    rows().forEach(function (r) { r.classList.toggle("selected", r === row); });
  }

  // URL の ?entry= に合わせて、選択中の行を示す（一覧を読み直したあとも保つ）。
  function syncSelection() {
    var id = new URLSearchParams(location.search).get("entry");
    var row = id && document.getElementById("row-" + id);
    if (row) row.classList.add("selected");
  }

  document.addEventListener("htmx:beforeRequest", function (e) {
    var elt = e.detail.elt;
    if (elt && elt.classList && elt.classList.contains("row")) select(elt);
  });

  document.addEventListener("htmx:afterSettle", syncSelection);
  document.addEventListener("DOMContentLoaded", syncSelection);

  // j / k で次・前のエントリを開く（入力欄では無効）。
  document.addEventListener("keydown", function (e) {
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    var t = e.target;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    if (e.key !== "j" && e.key !== "k") return;
    var list = rows();
    if (list.length === 0) return;
    var i = list.findIndex(function (r) { return r.classList.contains("selected"); });
    var next = e.key === "j" ? Math.min(i + 1, list.length - 1) : Math.max(i - 1, 0);
    if (i === -1) next = 0;
    var row = list[next];
    row.scrollIntoView({ block: "nearest" });
    row.click();
    e.preventDefault();
  });

  function flash(msg) {
    var el = document.getElementById("flash");
    if (!el) return;
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(flash.timer);
    flash.timer = setTimeout(function () { el.hidden = true; }, 6000);
  }

  document.addEventListener("htmx:responseError", function (e) {
    var xhr = e.detail.xhr;
    flash("エラー（" + xhr.status + "）: " + (xhr.responseText || "").trim().slice(0, 200));
  });
  document.addEventListener("htmx:sendError", function () {
    flash("サーバーに接続できません。ghsa-watch serve が動いているか確かめてください");
  });
})();
