package config

import (
	"bufio"
	"context"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/micro-orch/micro-orch/internal/db"
)

// HardwareInfo describes detected host resources for installer & 2 GB RAM protection.
type HardwareInfo struct {
	TotalRAMMB         int  `json:"total_ram_mb"`
	CPUCores           int  `json:"cpu_cores"`
	Needs2GBProtection bool `json:"needs_2gb_protection"`
}

// DetectHardware inspects CPU cores and total Linux RAM (/proc/meminfo).
func DetectHardware() HardwareInfo {
	ramMB := readLinuxTotalRAMMB()
	cores := runtime.NumCPU()
	return HardwareInfo{
		TotalRAMMB:         ramMB,
		CPUCores:           cores,
		Needs2GBProtection: ramMB > 0 && ramMB <= 2150,
	}
}

// ApplyLowRAMRuntimeTuning enforces GOMEMLIMIT=24MiB and GOGC=50 in-process
// when 2 GB RAM Protection Mode is active.
func ApplyLowRAMRuntimeTuning(protection2GB bool) {
	if !protection2GB {
		return
	}
	debug.SetMemoryLimit(24 * 1024 * 1024)
	debug.SetGCPercent(50)
}

func readLinuxTotalRAMMB() int {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.Atoi(fields[1])
				if err == nil {
					return kb / 1024
				}
			}
			return 0
		}
	}
	return 0
}

// SettingsStore reads and writes key-value entries in SQLite system_settings.
type SettingsStore struct {
	store *db.DB
}

func NewSettingsStore(store *db.DB) *SettingsStore {
	return &SettingsStore{store: store}
}

func (s *SettingsStore) Get(ctx context.Context, key, fallback string) string {
	var val string
	err := s.store.Read().QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, key).Scan(&val)
	if err != nil || val == "" {
		return fallback
	}
	return val
}

func (s *SettingsStore) Set(ctx context.Context, key, value string) error {
	now := time.Now().UTC().Unix()
	_, err := s.store.Write().ExecContext(ctx, `
INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, now,
	)
	return err
}

func (s *SettingsStore) GetAll(ctx context.Context) (map[string]string, error) {
	rows, err := s.store.Read().QueryContext(ctx, `SELECT key, value FROM system_settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err == nil {
			out[k] = v
		}
	}
	return out, rows.Err()
}
