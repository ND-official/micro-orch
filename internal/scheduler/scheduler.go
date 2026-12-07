package scheduler

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
	"time"

	"github.com/micro-orch/micro-orch/internal/db"
)

// Enqueuer decouples the scheduler from runner.Pool for clean testing and wiring.
type Enqueuer interface {
	Enqueue(ctx context.Context, scriptID int64, triggerSource, payload string) (int64, error)
}

type restartState struct {
	consecutiveFails int
	nextAllowed      time.Time
}

// Scheduler drives cron, interval, one-time, and 24/7 continuous scripts.
type Scheduler struct {
	store    *db.DB
	enqueuer Enqueuer
	interval time.Duration
	nowFunc  func() time.Time

	alive   atomic.Bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	backoff map[int64]*restartState
}

// New creates a Scheduler with a default 1-second tick interval.
func New(store *db.DB, enqueuer Enqueuer) *Scheduler {
	return &Scheduler{
		store:    store,
		enqueuer: enqueuer,
		interval: 1 * time.Second,
		nowFunc:  time.Now,
		backoff:  make(map[int64]*restartState),
	}
}

// Start launches the scheduler background loop.
func (s *Scheduler) Start(ctx context.Context) {
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.alive.Store(true)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.alive.Store(false)

		// Perform an immediate tick on startup so 24/7 and overdue jobs start promptly.
		s.Tick(runCtx)

		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()

		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				s.Tick(runCtx)
			}
		}
	}()
}

// Stop halts the scheduler loop cleanly.
func (s *Scheduler) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
}

// IsAlive reports whether the scheduler loop is currently running.
func (s *Scheduler) IsAlive() bool {
	return s.alive.Load()
}

// Tick evaluates due cron/interval scripts and supervises 24/7 continuous scripts.
func (s *Scheduler) Tick(ctx context.Context) {
	now := s.nowFunc().UTC()
	s.tickScheduled(ctx, now)
	s.tickContinuous(ctx, now)
}

func (s *Scheduler) tickScheduled(ctx context.Context, now time.Time) {
	rows, err := s.store.Read().QueryContext(ctx, `
SELECT id, trigger_type, cron_expr, timezone, gap_seconds, is_one_time, next_run_at
FROM scripts
WHERE enabled = 1 AND trigger_type IN ('cron', 'interval')`)
	if err != nil {
		return
	}
	defer rows.Close()

	type schedRow struct {
		id          int64
		triggerType string
		cronExpr    string
		tz          string
		gapSeconds  int
		isOneTime   int
		nextRunAt   sql.NullInt64
	}
	var items []schedRow
	for rows.Next() {
		var r schedRow
		if err := rows.Scan(&r.id, &r.triggerType, &r.cronExpr, &r.tz, &r.gapSeconds, &r.isOneTime, &r.nextRunAt); err == nil {
			items = append(items, r)
		}
	}

	nowUnix := now.Unix()
	for _, item := range items {
		// Initialize next_run_at if missing.
		if !item.nextRunAt.Valid {
			nextUnix, ok := computeNextRun(item.triggerType, item.cronExpr, item.tz, item.gapSeconds, now)
			if ok {
				_, _ = s.store.Write().ExecContext(ctx,
					`UPDATE scripts SET next_run_at = ? WHERE id = ?`, nextUnix, item.id)
			}
			continue
		}

		if item.nextRunAt.Int64 > nowUnix {
			continue
		}

		// Due now: enqueue execution.
		_, _ = s.enqueuer.Enqueue(ctx, item.id, "cron", "")

		if item.isOneTime == 1 {
			_, _ = s.store.Write().ExecContext(ctx,
				`UPDATE scripts SET enabled = 0, next_run_at = NULL WHERE id = ?`, item.id)
			continue
		}

		nextUnix, ok := computeNextRun(item.triggerType, item.cronExpr, item.tz, item.gapSeconds, now)
		if ok {
			_, _ = s.store.Write().ExecContext(ctx,
				`UPDATE scripts SET next_run_at = ? WHERE id = ?`, nextUnix, item.id)
		} else {
			_, _ = s.store.Write().ExecContext(ctx,
				`UPDATE scripts SET next_run_at = NULL WHERE id = ?`, item.id)
		}
	}
}

func (s *Scheduler) tickContinuous(ctx context.Context, now time.Time) {
	rows, err := s.store.Read().QueryContext(ctx, `
SELECT id FROM scripts WHERE enabled = 1 AND trigger_type = '24x7'`)
	if err != nil {
		return
	}
	defer rows.Close()

	var scriptIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			scriptIDs = append(scriptIDs, id)
		}
	}

	for _, id := range scriptIDs {
		var active int
		if err := s.store.Read().QueryRowContext(ctx, `
SELECT COUNT(1) FROM executions WHERE script_id = ? AND status IN ('queued', 'running')`, id,
		).Scan(&active); err != nil || active > 0 {
			continue
		}

		// Check last execution status to apply crash backoff if needed.
		var lastStatus sql.NullString
		_ = s.store.Read().QueryRowContext(ctx, `
SELECT status FROM executions WHERE script_id = ? ORDER BY id DESC LIMIT 1`, id,
		).Scan(&lastStatus)

		if lastStatus.Valid && lastStatus.String == "stopped" {
			// Respect manual stop until re-enabled or manually restarted.
			continue
		}

		s.mu.Lock()
		st, ok := s.backoff[id]
		if !ok {
			st = &restartState{}
			s.backoff[id] = st
		}
		if lastStatus.Valid && lastStatus.String == "failed" {
			if now.Before(st.nextAllowed) {
				s.mu.Unlock()
				continue
			}
			st.consecutiveFails++
			delay := time.Duration(1<<min(st.consecutiveFails, 6)) * time.Second
			if delay > 60*time.Second {
				delay = 60 * time.Second
			}
			st.nextAllowed = now.Add(delay)
		} else {
			st.consecutiveFails = 0
			st.nextAllowed = time.Time{}
		}
		s.mu.Unlock()

		_, _ = s.enqueuer.Enqueue(ctx, id, "24x7", "")
	}
}

func computeNextRun(triggerType, cronExpr, tz string, gapSeconds int, after time.Time) (int64, bool) {
	switch triggerType {
	case "interval":
		if gapSeconds <= 0 {
			return 0, false
		}
		return after.Add(time.Duration(gapSeconds) * time.Second).Unix(), true
	case "cron":
		spec, err := ParseCron(cronExpr)
		if err != nil {
			return 0, false
		}
		loc, err := time.LoadLocation(tz)
		if err != nil || tz == "" {
			loc = time.UTC
		}
		next, err := spec.Next(after, loc)
		if err != nil {
			return 0, false
		}
		return next.UTC().Unix(), true
	default:
		return 0, false
	}
}
