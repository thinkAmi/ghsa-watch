package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/thinkAmi/ghsa-watch/internal/ratelimit"
)

// LoadRateLimits は ratelimit.Store の実装。
func (s *Store) LoadRateLimits(ctx context.Context) ([]ratelimit.State, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT host, remaining, limit_total, COALESCE(reset_at, ''), COALESCE(blocked_until, ''), backoff, COALESCE(reason, '')
		 FROM rate_limits ORDER BY host`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ratelimit.State
	for rows.Next() {
		var st ratelimit.State
		var remaining, limit sql.NullInt64
		var reset, blocked string
		if err := rows.Scan(&st.Host, &remaining, &limit, &reset, &blocked, &st.Backoff, &st.Reason); err != nil {
			return nil, err
		}
		st.Known = remaining.Valid
		st.Remaining, st.Limit = int(remaining.Int64), int(limit.Int64)
		st.ResetAt, st.BlockedUntil = ParseTime(reset), ParseTime(blocked)
		out = append(out, st)
	}
	return out, rows.Err()
}

// SaveRateLimit は ratelimit.Store の実装。
func (s *Store) SaveRateLimit(ctx context.Context, st ratelimit.State) error {
	var remaining, limit sql.NullInt64
	if st.Known {
		remaining = sql.NullInt64{Int64: int64(st.Remaining), Valid: true}
		limit = sql.NullInt64{Int64: int64(st.Limit), Valid: st.Limit > 0}
	}
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO rate_limits(host, remaining, limit_total, reset_at, blocked_until, backoff, reason, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(host) DO UPDATE SET remaining = excluded.remaining, limit_total = excluded.limit_total,
		   reset_at = excluded.reset_at, blocked_until = excluded.blocked_until, backoff = excluded.backoff,
		   reason = excluded.reason, updated_at = excluded.updated_at`,
		st.Host, remaining, limit, nullTime(st.ResetAt), nullTime(st.BlockedUntil), st.Backoff, nullStr(st.Reason), Now())
	return err
}

func nullTime(t time.Time) sql.NullString {
	if t.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: FormatTime(t), Valid: true}
}
