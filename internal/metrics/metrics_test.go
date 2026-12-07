package metrics

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/micro-orch/micro-orch/internal/db"
)

func TestComputeHealthFormula(t *testing.T) {
	// Healthy system -> 100%
	h := ComputeHealth(HealthInput{
		RAMPct: 40, CPU5MinAvgPct: 20, DiskPct: 50,
		FailedRuns24h: 0, TotalRuns24h: 10, EnabledServiceDown: false,
	})
	if h.Score != 100 {
		t.Fatalf("expected 100%% healthy, got %+v", h)
	}

	// RAM > 95% (-40), CPU > 90% (-15), Disk > 85% (-20), 50% fail (-7.5), Svc down (-10) = 7.5 -> 8%
	h2 := ComputeHealth(HealthInput{
		RAMPct: 96, CPU5MinAvgPct: 92, DiskPct: 88,
		FailedRuns24h: 5, TotalRuns24h: 10, EnabledServiceDown: true,
	})
	if h2.PRAM != 40 || h2.PCPU != 15 || h2.PDisk != 20 || h2.PSvc != 10 || h2.Score != 8 {
		t.Fatalf("unexpected degraded health breakdown: %+v", h2)
	}
}

func TestProcReaderAndSQLiteAggregation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	store, err := db.Open(filepath.Join(dir, "metrics.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	col := NewCollector(store, dir, func() int { return 2 }, false)

	// On Linux (including GitHub Actions ubuntu-latest), /proc must return positive RAM & Disk totals.
	if runtime.GOOS == "linux" {
		_ = col.reader.ReadSample(2)
		time.Sleep(50 * time.Millisecond)
		s := col.reader.ReadSample(2)
		if s.RAMTotalMB <= 0 || s.DiskTotalGB <= 0 {
			t.Fatalf("expected positive Linux RAM/Disk totals, got %+v", s)
		}
	}

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// Insert an 8-day-old sample (should be pruned) and 3 recent samples in the same hour.
	_ = col.InsertSample(ctx, Sample{Timestamp: now.Add(-8 * 24 * time.Hour).Unix(), CPUPct: 50, RAMTotalMB: 2048})
	_ = col.InsertSample(ctx, Sample{Timestamp: now.Add(-40 * time.Minute).Unix(), CPUPct: 20, RAMUsedMB: 500, RAMTotalMB: 2048, ActiveScriptsCount: 1})
	_ = col.InsertSample(ctx, Sample{Timestamp: now.Add(-20 * time.Minute).Unix(), CPUPct: 40, RAMUsedMB: 600, RAMTotalMB: 2048, ActiveScriptsCount: 3})

	if err := col.PruneOlderThan7Days(ctx, now); err != nil {
		t.Fatalf("PruneOlderThan7Days: %v", err)
	}

	// 7d range uses 1-hour buckets -> should aggregate the 2 recent samples cleanly without the 8-day-old row.
	pts, err := col.QueryRange(ctx, "7d", now)
	if err != nil {
		t.Fatalf("QueryRange(7d): %v", err)
	}
	if len(pts) == 0 {
		t.Fatal("expected aggregated points in 7d range")
	}
	for _, p := range pts {
		if p.Timestamp < now.Add(-7*24*time.Hour).Unix() {
			t.Fatalf("stale 8-day-old sample was not pruned: %+v", p)
		}
	}
}
