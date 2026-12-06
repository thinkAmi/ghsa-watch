package web

import (
	"net/http"
	"strconv"
)

type pageView struct {
	Tree      treeView
	List      listView
	Sync      syncView
	Title     string
	DetailURL string // ページを開いたときに読み込む詳細（?entry=）
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sc := scopeFrom(r)
	tree, err := s.buildTree(ctx, sc)
	if err != nil {
		s.fail(w, err)
		return
	}
	list, err := s.buildList(ctx, sc)
	if err != nil {
		s.fail(w, err)
		return
	}
	p := pageView{Tree: tree, List: list, Sync: s.buildSync(ctx), Title: sc.title()}
	if id, err := strconv.ParseInt(r.URL.Query().Get("entry"), 10, 64); err == nil && id > 0 {
		p.DetailURL = sc.url("/ui/entries/" + strconv.FormatInt(id, 10))
		for i := range p.List.Rows {
			p.List.Rows[i].Selected = p.List.Rows[i].ID == id
		}
	}
	s.render(w, http.StatusOK, part{"page", p})
}

func (s *Server) handleTree(w http.ResponseWriter, r *http.Request) {
	tree, err := s.buildTree(r.Context(), scopeFrom(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, http.StatusOK, part{"tree", tree})
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	list, err := s.buildList(r.Context(), scopeFrom(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, http.StatusOK, part{"list", list})
}

// handleDetail は詳細を返し、エントリを既読にする（設計 §12.3）。
func (s *Server) handleDetail(w http.ResponseWriter, r *http.Request) {
	id, err := entryID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.opt.Store.MarkRead(r.Context(), []int64{id}, false); err != nil {
		s.fail(w, err)
		return
	}
	s.renderDetail(w, r, id)
}

func (s *Server) handleUnread(w http.ResponseWriter, r *http.Request) {
	id, err := entryID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.opt.Store.MarkRead(r.Context(), []int64{id}, true); err != nil {
		s.fail(w, err)
		return
	}
	s.renderDetail(w, r, id)
}

// renderDetail は詳細と、一覧の行・ツリー（未読数）の更新（out-of-band）を返す。
func (s *Server) renderDetail(w http.ResponseWriter, r *http.Request, id int64) {
	ctx := r.Context()
	sc := scopeFrom(r)
	d, err := s.opt.Store.GetEntry(ctx, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	row := newRow(d.EntrySummary, sc)
	row.OOB, row.Selected = true, true
	tree, err := s.buildTree(ctx, sc)
	if err != nil {
		s.fail(w, err)
		return
	}
	tree.OOB = true
	s.render(w, http.StatusOK, part{"detail", newDetail(d, sc)}, part{"row", row}, part{"tree", tree})
}

// handleReadAll は一覧の範囲の未読をすべて既読にする。フォルダなら配下すべて、リポジトリならそのリポジトリだけ（設計 §12.3）。
func (s *Server) handleReadAll(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sc := scopeFrom(r)
	if _, err := s.opt.Store.MarkAllRead(ctx, sc.filter()); err != nil {
		s.fail(w, err)
		return
	}
	list, err := s.buildList(ctx, sc)
	if err != nil {
		s.fail(w, err)
		return
	}
	tree, err := s.buildTree(ctx, sc)
	if err != nil {
		s.fail(w, err)
		return
	}
	tree.OOB = true
	s.render(w, http.StatusOK, part{"list", list}, part{"tree", tree})
}
