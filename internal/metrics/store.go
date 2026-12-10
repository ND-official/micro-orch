package metrics

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/micro-orch/micro-orch/internal/db"
)

const retention7DaysSeconds = 7 * 24 * 3600

// Sample represents a single row in metrics_history.
type Sample struct {
	Timestamp          int64   `json:"timestamp"`
	CPUPct             float64 `json:"cpu_pct"`
	RAMUsedMB          float64 `json:"ram_used_mb"`
	RAMTotalMB         float64 `json:"ram_total_mb"`
	DiskUsedGB         float64 `json:"disk_used_gb"`
	DiskTotalGB        float64 `json:"disk_total_gb"`
	NetRXKB            float64 `json:"net_rx_kb"`
	NetTXKB            float64 `json:"net_tx_kb"`
	SwapUsedMB         float64 `json:"swap_used_mb"`
	ActiveScriptsCount int     `json:"active_scripts_count"`
}

// Collector samples host metrics on a fixed cadence, persists them to SQLite,
// prunes data older than 7 days, and serves range-aggregated chart queries.
type Collector struct {
	store          *db.DB
	reader         *ProcReader
	activeCountFn  func() int
	sampleInterval time.Duration

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewCollector creates a metrics collector (15s default, 30s in 2 GB protection mode).
func NewCollector(store *db.DB, diskPath string, activeCountFn func() int, protection2GB bool) *Collector {
	interval := 15 * time.Second
	if protection2GB {
		interval = 30 * time.Second
	}
	if activeCountFn == nil {
		activeCountFn = func() int { return 0 }
	}
	return &Collector{
		store:          store,
		reader:         NewProcReader(diskPath),
		activeCountFn:  activeCountFn,
		sampleInterval: interval,
	}
}

// Start begins periodic metric sampling and daily retention pruning.
func (c *Collector) Start(ctx context.Context) {
	runCtx, cancel := context.WithCancel(ctx)
	c.cancel = cancel

	// Prime CPU/Net delta baseline immediately.
	_ = c.reader.ReadSample(c.activeCountFn())

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()

		ticker := time.NewTicker(c.sampleInterval)
		defer ticker.Stop()

		pruneTicker := time.NewTicker(1 * time.Hour)
		defer pruneTicker.Stop()

		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				s := c.reader.ReadSample(c.activeCountFn())
				_ = c.InsertSample(runCtx, s)
			case <-pruneTicker.C:
				_ = c.PruneOlderThan7Days(runCtx, time.Now().UTC())
			}
		}
	}()
}

// Snapshot reads an immediate point-in-time hardware sample without writing to SQLite.
func (c *Collector) Snapshot() Sample {
	return c.reader.ReadSample(c.activeCountFn())
}

// Stop halts background sampling.
func (c *Collector) Stop() {
	if c.cancel != nil {
		c.cancel()
	}
	c.wg.Wait()
}

// InsertSample writes a single metrics snapshot into metrics_history.
func (c *Collector) InsertSample(ctx context.Context, s Sample) error {
	_, err := c.store.Write().ExecContext(ctx, `
INSERT OR REPLACE INTO metrics_history (
	timestamp, cpu_pct, ram_used_mb, ram_total_mb,
	disk_used_gb, disk_total_gb, net_rx_kb, net_tx_kb,
	swap_used_mb, active_scripts_count
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.Timestamp, s.CPUPct, s.RAMUsedMB, s.RAMTotalMB,
		s.DiskUsedGB, s.DiskTotalGB, s.NetRXKB, s.NetTXKB,
		s.SwapUsedMB, s.ActiveScriptsCount,
	)
	if err != nil {
		return fmt.Errorf("metrics: insert sample: %w", err)
	}
	return nil
}

// PruneOlderThan7Days deletes metrics_history rows older than 7 days relative to now.
func (c *Collector) PruneOlderThan7Days(ctx context.Context, now time.Time) error {
	cutoff := now.UTC().Unix() - retention7DaysSeconds
	_, err := c.store.Write().ExecContext(ctx, `DELETE FROM metrics_history WHERE timestamp < ?`, cutoff)
	if err != nil {
		return fmt.Errorf("metrics: prune old samples: %w", err)
	}
	return nil
}

// QueryRange returns time-bucketed metrics for Blueprint ranges: 2m, 1h, 12h, 24h, 7d.
func (c *Collector) QueryRange(ctx context.Context, rangeKey string, now time.Time) ([]Sample, error) {
	windowSec, bucketSec := resolveRangeWindow(rangeKey)
	since := now.UTC().Unix() - windowSec

	rows, err := c.store.Read().QueryContext(ctx, `
SELECT
	CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
	AVG(cpu_pct),
	AVG(ram_used_mb),
	MAX(ram_total_mb),
	AVG(disk_used_gb),
	MAX(disk_total_gb),
	AVG(net_rx_kb),
	AVG(net_tx_kb),
	AVG(swap_used_mb),
	MAX(active_scripts_count)
FROM metrics_history
WHERE timestamp >= ?
GROUP BY bucket_ts
ORDER BY bucket_ts ASC`,
		bucketSec, bucketSec, since,
	)
	if err != nil {
		return nil, fmt.Errorf("metrics: query range %q: %w", rangeKey, err)
	}
	defer rows.Close()

	var out []Sample
	for rows.Next() {
		var s Sample
		if err := rows.Scan(
			&s.Timestamp, &s.CPUPct, &s.RAMUsedMB, &s.RAMTotalMB,
			&s.DiskUsedGB, &s.DiskTotalGB, &s.NetRXKB, &s.NetTXKB,
			&s.SwapUsedMB, &s.ActiveScriptsCount,
		); err != nil {
			return nil, fmt.Errorf("metrics: scan range row: %w", err)
		}
		s.CPUPct = round1(s.CPUPct)
		s.RAMUsedMB = round1(s.RAMUsedMB)
		s.DiskUsedGB = round2(s.DiskUsedGB)
		s.NetRXKB = round1(s.NetRXKB)
		s.NetTXKB = round1(s.NetTXKB)
		s.SwapUsedMB = round1(s.SwapUsedMB)
		out = append(out, s)
	}
	return out, rows.Err()
}

func resolveRangeWindow(rangeKey string) (windowSec int64, bucketSec int64) {
	switch rangeKey {
	case "2m":
		return 120, 1
	case "1h":
		return 3600, 30
	case "12h":
		return 12 * 3600, 300
	case "24h":
		return 24 * 3600, 600
	case "7d":
		return retention7DaysSeconds, 3600
	default:
		return 3600, 30
	}
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }
