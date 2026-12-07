package db

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOpenPragmasAndMigrate(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "test.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer store.Close()

	// Verify WAL mode is genuinely enabled (guards against silent DSN misconfiguration).
	var journalMode string
	if err := store.Write().QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("expected journal_mode=wal, got %q", journalMode)
	}

	// Verify foreign_keys=ON.
	var fk int
	if err := store.Write().QueryRowContext(ctx, "PRAGMA foreign_keys;").Scan(&fk); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", fk)
	}

	// Verify trusted_schema=OFF.
	var ts int
	if err := store.Write().QueryRowContext(ctx, "PRAGMA trusted_schema;").Scan(&ts); err != nil {
		t.Fatalf("query trusted_schema: %v", err)
	}
	if ts != 0 {
		t.Fatalf("expected trusted_schema=0, got %d", ts)
	}

	// Run Migrate twice to verify idempotency.
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("first Migrate() error = %v", err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate() error = %v", err)
	}

	// Verify read pool rejects writes (query_only=ON).
	_, err = store.Read().ExecContext(ctx,
		`INSERT INTO system_settings (key, value, updated_at) VALUES ('k', 'v', 1)`)
	if err == nil {
		t.Fatal("expected read pool to reject INSERT when query_only=ON")
	}
}

func TestConcurrentReadWriteNoBusyError(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "concurrent.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer store.Close()

	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 64)

	// Concurrent writers
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, err := store.Write().ExecContext(ctx,
					`INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
					 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
					"k_"+string(rune('a'+worker)), "val", time.Now().Unix(),
				)
				if err != nil {
					errCh <- err
					return
				}
			}
		}(i)
	}

	// Concurrent readers
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				var count int
				if err := store.Read().QueryRowContext(ctx, `SELECT COUNT(1) FROM system_settings`).Scan(&count); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent read/write failed: %v", err)
	}
}
