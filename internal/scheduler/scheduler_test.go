package scheduler

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/micro-orch/micro-orch/internal/db"
)

type fakeEnqueuer struct {
	mu    sync.Mutex
	calls []struct {
		scriptID int64
		source   string
	}
	store *db.DB
}

func (f *fakeEnqueuer) Enqueue(ctx context.Context, scriptID int64, source, _ string) (int64, error) {
	f.mu.Lock()
	f.calls = append(f.calls, struct {
		scriptID int64
		source   string
	}{scriptID, source})
	f.mu.Unlock()

	res, err := f.store.Write().ExecContext(ctx, `
INSERT INTO executions (script_id, trigger_source, status, created_at)
VALUES (?, ?, 'queued', ?)`, scriptID, source, time.Now().UTC().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func TestCronParserAndAlarmBuilder(t *testing.T) {
	// Mon/Wed/Fri at 08:30
	expr, err := BuildAlarmCron(8, 30, []time.Weekday{time.Monday, time.Wednesday, time.Friday})
	if err != nil {
		t.Fatalf("BuildAlarmCron() error = %v", err)
	}
	if expr != "30 8 * * 1,3,5" {
		t.Fatalf("expected '30 8 * * 1,3,5', got %q", expr)
	}

	spec, err := ParseCron(expr)
	if err != nil {
		t.Fatalf("ParseCron() error = %v", err)
	}

	loc, err := time.LoadLocation("Asia/Colombo")
	if err != nil {
		loc = time.UTC
	}

	// Monday 2026-12-07 08:30 -> next should be Wednesday 2026-12-09 08:30
	base := time.Date(2026, 12, 7, 8, 30, 0, 0, loc)
	next, err := spec.Next(base, loc)
	if err != nil {
		t.Fatalf("Next() error = %v", err)
	}
	if next.Weekday() != time.Wednesday || next.Day() != 9 || next.Hour() != 8 || next.Minute() != 30 {
		t.Fatalf("unexpected next run: %v", next)
	}
}

func TestSchedulerOneTimeIntervalAnd24x7(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(filepath.Join(t.TempDir(), "sched.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	// 1. One-time cron already due
	_, err = store.Write().ExecContext(ctx, `
INSERT INTO scripts (name, folder_path, trigger_type, cron_expr, is_one_time, next_run_at, enabled, created_at, updated_at)
VALUES ('one-shot', '/tmp/a', 'cron', '0 10 * * *', 1, ?, 1, ?, ?)`,
		now.Add(-1*time.Minute).Unix(), now.Unix(), now.Unix())
	if err != nil {
		t.Fatalf("insert one-shot: %v", err)
	}

	// 2. Interval script already due (every 60s)
	_, err = store.Write().ExecContext(ctx, `
INSERT INTO scripts (name, folder_path, trigger_type, gap_seconds, next_run_at, enabled, created_at, updated_at)
VALUES ('poller', '/tmp/b', 'interval', 60, ?, 1, ?, ?)`,
		now.Unix(), now.Unix(), now.Unix())
	if err != nil {
		t.Fatalf("insert interval: %v", err)
	}

	// 3. 24/7 continuous script
	_, err = store.Write().ExecContext(ctx, `
INSERT INTO scripts (name, folder_path, trigger_type, enabled, created_at, updated_at)
VALUES ('daemon', '/tmp/c', '24x7', 1, ?, ?)`,
		now.Unix(), now.Unix())
	if err != nil {
		t.Fatalf("insert 24x7: %v", err)
	}

	enq := &fakeEnqueuer{store: store}
	sched := New(store, enq)
	sched.nowFunc = func() time.Time { return now }

	sched.Tick(ctx)

	if len(enq.calls) != 3 {
		t.Fatalf("expected 3 enqueued jobs (one-shot, interval, 24x7), got %d", len(enq.calls))
	}

	// Verify one-shot disabled itself.
	var enabled int
	_ = store.Read().QueryRowContext(ctx, `SELECT enabled FROM scripts WHERE name = 'one-shot'`).Scan(&enabled)
	if enabled != 0 {
		t.Fatalf("expected one-shot script to auto-disable, got enabled=%d", enabled)
	}

	// Second immediate tick must NOT re-enqueue 24x7 (already queued) or interval (next_run_at = now+60s).
	sched.Tick(ctx)
	if len(enq.calls) != 3 {
		t.Fatalf("expected no duplicate enqueue on immediate second tick, got %d", len(enq.calls))
	}
}
