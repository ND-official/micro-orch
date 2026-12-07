package config

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/micro-orch/micro-orch/internal/db"
)

func TestHardwareDetectAndSettingsStore(t *testing.T) {
	hw := DetectHardware()
	if hw.CPUCores <= 0 {
		t.Fatalf("expected positive CPUCores, got %d", hw.CPUCores)
	}

	ctx := context.Background()
	store, err := db.Open(filepath.Join(t.TempDir(), "cfg.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	ss := NewSettingsStore(store)
	if got := ss.Get(ctx, "timezone", "UTC"); got != "UTC" {
		t.Fatalf("expected fallback UTC, got %q", got)
	}
	if err := ss.Set(ctx, "timezone", "Asia/Colombo"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if got := ss.Get(ctx, "timezone", "UTC"); got != "Asia/Colombo" {
		t.Fatalf("expected Asia/Colombo, got %q", got)
	}
}
