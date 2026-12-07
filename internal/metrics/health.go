package metrics

import "math"

// HealthInput holds the live signals used to compute the Blueprint System Health %.
type HealthInput struct {
	RAMPct             float64 // Current RAM usage percentage (0..100)
	CPU5MinAvgPct      float64 // 5-minute rolling average CPU usage percentage (0..100)
	DiskPct            float64 // Current Disk usage percentage (0..100)
	FailedRuns24h      int     // Number of failed/timeout runs in the last 24h
	TotalRuns24h       int     // Total completed runs in the last 24h
	EnabledServiceDown bool    // True if an enabled Bot or Cloudflare Tunnel is disconnected
}

// HealthBreakdown returns the final health percentage (0..100) and each penalty component.
type HealthBreakdown struct {
	Score int     `json:"score"`
	PRAM  int     `json:"p_ram"`
	PCPU  int     `json:"p_cpu"`
	PDisk int     `json:"p_disk"`
	PFail float64 `json:"p_fail"`
	PSvc  int     `json:"p_svc"`
}

// ComputeHealth calculates:
// Health = max(0, 100 - P_ram - P_cpu - P_disk - P_fail - P_svc)
func ComputeHealth(in HealthInput) HealthBreakdown {
	var b HealthBreakdown

	switch {
	case in.RAMPct > 95:
		b.PRAM = 40
	case in.RAMPct > 85:
		b.PRAM = 20
	}

	if in.CPU5MinAvgPct > 90 {
		b.PCPU = 15
	}

	if in.DiskPct > 85 {
		b.PDisk = 20
	}

	if in.TotalRuns24h > 0 && in.FailedRuns24h > 0 {
		ratio := float64(in.FailedRuns24h) / float64(in.TotalRuns24h)
		if ratio > 1 {
			ratio = 1
		}
		b.PFail = math.Round(ratio*15*10) / 10
	}

	if in.EnabledServiceDown {
		b.PSvc = 10
	}

	raw := 100.0 - float64(b.PRAM) - float64(b.PCPU) - float64(b.PDisk) - b.PFail - float64(b.PSvc)
	if raw < 0 {
		raw = 0
	}
	b.Score = int(math.Round(raw))
	return b
}
