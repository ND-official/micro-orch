package secrets

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/micro-orch/micro-orch/internal/db"
)

func setupTestVault(t *testing.T) (*Vault, *db.DB) {
	t.Helper()
	dir := t.TempDir()

	store, err := db.Open(filepath.Join(dir, "vault.db"))
	if err != nil {
		t.Fatalf("db.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if err := store.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}

	key, err := LoadOrGenerateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("LoadOrGenerateMasterKey() error = %v", err)
	}
	return NewVault(store, key), store
}

func TestAESGCMRoundtripAndTamperDetection(t *testing.T) {
	key, err := LoadOrGenerateMasterKey(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatalf("LoadOrGenerateMasterKey() error = %v", err)
	}

	ct, err := EncryptAESGCM(key, []byte("top-secret-token"))
	if err != nil {
		t.Fatalf("EncryptAESGCM() error = %v", err)
	}

	pt, err := DecryptAESGCM(key, ct)
	if err != nil || string(pt) != "top-secret-token" {
		t.Fatalf("DecryptAESGCM() got %q, err=%v", string(pt), err)
	}

	// Flip a bit in ciphertext -> must fail authentication.
	ct[len(ct)-1] ^= 0x01
	if _, err := DecryptAESGCM(key, ct); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered ciphertext, got %v", err)
	}
}

func TestVaultScopingAndMasking(t *testing.T) {
	ctx := context.Background()
	v, _ := setupTestVault(t)

	if _, err := v.Set(ctx, "GLOBAL_API_KEY", "sk-global-123", true, "global"); err != nil {
		t.Fatalf("Set global secret: %v", err)
	}
	if _, err := v.Set(ctx, "SCRIPT1_TOKEN", "tok-script-1", true, "[1, 3]"); err != nil {
		t.Fatalf("Set scoped secret: %v", err)
	}
	if _, err := v.Set(ctx, "LOG_LEVEL", "debug", false, "global"); err != nil {
		t.Fatalf("Set plaintext var: %v", err)
	}

	// List must never expose secret plaintext.
	entries, err := v.List(ctx)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	for _, e := range entries {
		if e.IsSecret && e.Value != "" {
			t.Fatalf("secret %q value leaked in List(): %q", e.KeyName, e.Value)
		}
		if !e.IsSecret && e.KeyName == "LOG_LEVEL" && e.Value != "debug" {
			t.Fatalf("expected plaintext var LOG_LEVEL=debug, got %q", e.Value)
		}
	}

	// Script 1 gets GLOBAL_API_KEY + SCRIPT1_TOKEN + LOG_LEVEL.
	env1, secVals1, err := v.ResolveForScript(ctx, 1)
	if err != nil {
		t.Fatalf("ResolveForScript(1) error = %v", err)
	}
	if env1["GLOBAL_API_KEY"] != "sk-global-123" || env1["SCRIPT1_TOKEN"] != "tok-script-1" || env1["LOG_LEVEL"] != "debug" {
		t.Fatalf("unexpected env1: %+v", env1)
	}
	if len(secVals1) != 2 {
		t.Fatalf("expected 2 secret values for redactor, got %d", len(secVals1))
	}

	// Script 2 must NOT get SCRIPT1_TOKEN.
	env2, secVals2, err := v.ResolveForScript(ctx, 2)
	if err != nil {
		t.Fatalf("ResolveForScript(2) error = %v", err)
	}
	if _, exists := env2["SCRIPT1_TOKEN"]; exists {
		t.Fatal("script 2 unexpectedly received script 1's scoped secret")
	}
	if len(secVals2) != 1 {
		t.Fatalf("expected 1 secret value for script 2, got %d", len(secVals2))
	}
}

func TestBackendEnforced10SecondRevealAndAuditLog(t *testing.T) {
	ctx := context.Background()
	v, store := setupTestVault(t)

	now := time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)
	v.nowFunc = func() time.Time { return now }

	secID, err := v.Set(ctx, "DB_PASS", "ultra-secret-pw", true, "global")
	if err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	token, _, err := v.RequestReveal(1, secID)
	if err != nil {
		t.Fatalf("RequestReveal() error = %v", err)
	}

	// Attempt at 0s -> must reject.
	if _, err := v.CompleteReveal(ctx, 1, token, "127.0.0.1"); !errors.Is(err, ErrRevealTooEarly) {
		t.Fatalf("expected ErrRevealTooEarly at 0s, got %v", err)
	}

	// Attempt at 9s -> must still reject.
	now = now.Add(9 * time.Second)
	if _, err := v.CompleteReveal(ctx, 1, token, "127.0.0.1"); !errors.Is(err, ErrRevealTooEarly) {
		t.Fatalf("expected ErrRevealTooEarly at 9s, got %v", err)
	}

	// Attempt at 10s -> must succeed.
	now = now.Add(1 * time.Second)
	val, err := v.CompleteReveal(ctx, 1, token, "127.0.0.1")
	if err != nil || val != "ultra-secret-pw" {
		t.Fatalf("expected successful reveal at 10s, got val=%q err=%v", val, err)
	}

	// Token is single-use -> second attempt must fail.
	if _, err := v.CompleteReveal(ctx, 1, token, "127.0.0.1"); !errors.Is(err, ErrRevealNotFound) {
		t.Fatalf("expected ErrRevealNotFound on reuse, got %v", err)
	}

	// Verify audit log row was recorded.
	var auditCount int
	if err := store.Read().QueryRowContext(ctx,
		`SELECT COUNT(1) FROM audit_logs WHERE action = 'secret_reveal' AND target = 'DB_PASS'`,
	).Scan(&auditCount); err != nil {
		t.Fatalf("query audit_logs: %v", err)
	}
	if auditCount != 1 {
		t.Fatalf("expected 1 audit_logs entry, got %d", auditCount)
	}
}

func TestEncryptedVaultBackupExportImport(t *testing.T) {
	ctx := context.Background()
	v1, _ := setupTestVault(t)

	if _, err := v1.Set(ctx, "API_KEY", "secret-abc", true, "global"); err != nil {
		t.Fatalf("Set API_KEY: %v", err)
	}
	if _, err := v1.Set(ctx, "ENV_NAME", "prod", false, "global"); err != nil {
		t.Fatalf("Set ENV_NAME: %v", err)
	}

	backup, err := v1.ExportEncryptedBackup(ctx, "MyMasterPass#2026")
	if err != nil {
		t.Fatalf("ExportEncryptedBackup() error = %v", err)
	}

	// Import into a brand-new vault with a different master.key.
	v2, _ := setupTestVault(t)

	// Wrong password must fail.
	if _, err := v2.ImportEncryptedBackup(ctx, backup, "wrong-password"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed with wrong password, got %v", err)
	}

	// Correct password must restore both entries.
	count, err := v2.ImportEncryptedBackup(ctx, backup, "MyMasterPass#2026")
	if err != nil || count != 2 {
		t.Fatalf("ImportEncryptedBackup() got count=%d err=%v", count, err)
	}

	env, _, err := v2.ResolveForScript(ctx, 1)
	if err != nil {
		t.Fatalf("ResolveForScript() error = %v", err)
	}
	if env["API_KEY"] != "secret-abc" || env["ENV_NAME"] != "prod" {
		t.Fatalf("restored vault mismatch: %+v", env)
	}
}
