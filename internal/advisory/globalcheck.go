package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/httpc"
	"github.com/thinkAmi/ghsa-watch/internal/ratelimit"
	"github.com/thinkAmi/ghsa-watch/internal/store"
)

// GlobalRecheckInterval は、グローバル DB に未掲載と確かめた GHSA を、もう一度確かめるまでの間隔。
const GlobalRecheckInterval = 24 * time.Hour

// GlobalCheckResult はグローバル DB への問い合わせの結果。
type GlobalCheckResult struct {
	// Checked は問い合わせた数、Found はそのうち掲載済みだった数。
	Checked int
	Found   int
	// Limited は回数制限で打ち切った理由。
	Limited *ratelimit.LimitError
	// Failed は一時的な失敗の数（次回やり直す）。
	Failed int
}

// GlobalChecker は、OSV の all.zip に見つからなかったリポジトリ advisory について、
// GitHub のグローバル DB（GET /advisories/{ghsa_id}）に載っているかを確かめる（設計 §8.2）。
// all.zip は RubyGems と npm のものしか持たないので、グローバル DB では別のエコシステム（Maven など）に
// だけ載っている GHSA を repo_only と誤判定しないため。送るのは公開済みの GHSA ID だけ。
type GlobalChecker struct {
	Client *httpc.Client
	Store  *store.Store
	// BaseURL はテスト用。空なら GitHubBaseURL。
	BaseURL string
	Now     func() time.Time
}

// ghsaIDRe は URL に入れる前に形を確かめるためのもの。
var ghsaIDRe = regexp.MustCompile(`^GHSA(-[a-z0-9]{4}){3}$`)

// Check は候補を問い合わせて結果を保存する。
func (c *GlobalChecker) Check(ctx context.Context) (GlobalCheckResult, error) {
	var res GlobalCheckResult
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	ids, err := c.Store.GlobalCheckCandidates(ctx, now().Add(-GlobalRecheckInterval))
	if err != nil {
		return res, err
	}
	base := GitHubBaseURL
	if c.BaseURL != "" {
		base = strings.TrimRight(c.BaseURL, "/")
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if !ghsaIDRe.MatchString(id) {
			continue
		}
		body, _, err := c.Client.Get(ctx, base+"/advisories/"+id, http.Header{"Accept": {"application/vnd.github+json"}})
		var le *ratelimit.LimitError
		switch {
		case errors.As(err, &le):
			res.Limited = le
			return res, nil
		case httpc.IsStatus(err, http.StatusNotFound):
			res.Checked++
			if err := c.Store.SaveGlobalCheck(ctx, id, false, ""); err != nil {
				return res, err
			}
		case err != nil:
			res.Failed++
		default:
			var a struct {
				Type string `json:"type"`
			}
			if err := json.Unmarshal(body, &a); err != nil {
				res.Failed++
				continue
			}
			// 未レビュー（unreviewed）のものは OSV に入らないので、未掲載として扱う。
			inGlobal := a.Type == "reviewed"
			res.Checked++
			if inGlobal {
				res.Found++
			}
			if err := c.Store.SaveGlobalCheck(ctx, id, inGlobal, a.Type); err != nil {
				return res, fmt.Errorf("%s: %w", id, err)
			}
		}
	}
	return res, nil
}
