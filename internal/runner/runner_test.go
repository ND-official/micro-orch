package runner

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/micro-orch/micro-orch/internal/db"
	"github.com/micro-orch/micro-orch/internal/secrets"
)

func TestRedactingWriterAcrossChunkBoundaries(t *testing.T) {
	var out bytes.Buffer
	rw := NewRedactingWriter(&out, []string{"sk-super-secret-999", "tok-123"})

	// Split the secret right across two Write() chunks.
	_, _ = rw.Write([]byte("line1: key=sk-super-"))
	_, _ = rw.Write([]byte("secret-999 done\nline2: tok-123\n"))
	_, _ = rw.Write([]byte("line3\nline4\nline5\nline6\nline7\n"))
	if err := rw.Flush(); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	got := out.String()
	if strings.Contains(got, "sk-super-secret-999") || strings.Contains(got, "tok-123") {
		t.Fatalf("secret leaked in redacted output: %q", got)
	}
	if !strings.Contains(got, "key=[REDACTED] done") || !strings.Contains(got, "line2: [REDACTED]") {
		t.Fatalf("expected [REDACTED] placeholders in output, got: %q", got)
	}

	lines := rw.LastLines()
	if len(lines) != 5 || lines[0] != "line3" || lines[4] != "line7" {
		t.Fatalf("expected last 5 lines [line3..line7], got %v", lines)
	}
}

func setupTestPool(t *testing.T, maxConcurrent int) (*Pool, *db.DB, *secrets.Vault, string) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available in test environment")
	}

	dir := t.TempDir()
	store, err := db.Open(filepath.Join(dir, "orch.db"))
	if err != nil {
		t.Fatalf("db.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if err := store.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}

	key, err := secrets.LoadOrGenerateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("LoadOrGenerateMasterKey() error = %v", err)
	}
	vault := secrets.NewVault(store, key)

	pool, err := NewPool(store, vault, PoolConfig{
		LogsDir:       filepath.Join(dir, "logs"),
		TempDir:       filepath.Join(dir, "temp"),
		MaxConcurrent: maxConcurrent,
		GracePeriod:   1 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	// Force direct python3 execution without cgroups in unit tests.
	pool.cgroupMode = CgroupModeNone
	pool.envMgr.UVPath = ""

	if err := pool.Start(context.Background()); err != nil {
		t.Fatalf("pool.Start() error = %v", err)
	}
	t.Cleanup(func() { pool.Close() })

	return pool, store, vault, dir
}

func insertTestScript(t *testing.T, store *db.DB, name, folder, entry string, timeoutSec int) int64 {
	t.Helper()
	now := time.Now().UTC().Unix()
	res, err := store.Write().ExecContext(context.Background(), `
INSERT INTO scripts (name, folder_path, entry_file, trigger_type, timeout_seconds, created_at, updated_at)
VALUES (?, ?, ?, 'manual', ?, ?, ?)`,
		name, folder, entry, timeoutSec, now, now,
	)
	if err != nil {
		t.Fatalf("insert script: %v", err)
	}
	id, _ := res.LastInsertId()
	return id
}

func waitForStatus(t *testing.T, store *db.DB, execID int64, timeout time.Duration) (status, summary, logPath string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := store.Read().QueryRowContext(context.Background(),
			`SELECT status, summary_md, log_file_path FROM executions WHERE id = ?`, execID,
		).Scan(&status, &summary, &logPath)
		if err == nil && status != "queued" && status != "running" {
			return status, summary, logPath
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("execution %d did not finish within %v (last status=%q)", execID, timeout, status)
	return
}

func TestExecutionSecretRedactionAndCustomSummary(t *testing.T) {
	ctx := context.Background()
	pool, store, vault, dir := setupTestPool(t, 1)

	if _, err := vault.Set(ctx, "MY_API_SECRET", "sk-live-top-secret-42", true, "global"); err != nil {
		t.Fatalf("vault.Set: %v", err)
	}

	scriptDir := filepath.Join(dir, "scripts", "demo")
	if err := os.MkdirAll(scriptDir, 0o700); err != nil {
		t.Fatalf("mkdir script: %v", err)
	}
	pyCode := `import os
sec = os.environ.get("MY_API_SECRET", "")
print("Leaking secret on purpose:", sec)
with open(os.environ["ORCH_SUMMARY_FILE"], "w") as f:
    f.write("## Custom Report\nProcessed 42 items with " + sec + "\n")
`
	if err := os.WriteFile(filepath.Join(scriptDir, "main.py"), []byte(pyCode), 0o600); err != nil {
		t.Fatalf("write main.py: %v", err)
	}

	scriptID := insertTestScript(t, store, "demo-summary", scriptDir, "main.py", 10)
	execID, err := pool.Enqueue(ctx, scriptID, "web", "")
	if err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}

	status, summary, logPath := waitForStatus(t, store, execID, 10*time.Second)
	if status != "success" {
		t.Fatalf("expected status=success, got %q", status)
	}

	// Verify log file redacted the secret.
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	if strings.Contains(string(logBytes), "sk-live-top-secret-42") {
		t.Fatalf("secret leaked to disk log: %s", string(logBytes))
	}
	if !strings.Contains(string(logBytes), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in disk log, got: %s", string(logBytes))
	}

	// Verify custom summary was captured AND redacted.
	if !strings.Contains(summary, "## Custom Report") || strings.Contains(summary, "sk-live-top-secret-42") {
		t.Fatalf("unexpected custom summary: %q", summary)
	}
}

func TestFallbackSummaryTimeoutAndGracefulStop(t *testing.T) {
	ctx := context.Background()
	pool, store, _, dir := setupTestPool(t, 2)

	// 1. Timeout test (sleeps 10s with 1s timeout)
	timeoutDir := filepath.Join(dir, "scripts", "timeout-job")
	_ = os.MkdirAll(timeoutDir, 0o700)
	_ = os.WriteFile(filepath.Join(timeoutDir, "main.py"), []byte("import time\nprint('starting sleep')\ntime.sleep(10)\n"), 0o600)

	timeoutScriptID := insertTestScript(t, store, "timeout-job", timeoutDir, "main.py", 1)
	timeoutExecID, err := pool.Enqueue(ctx, timeoutScriptID, "cron", "")
	if err != nil {
		t.Fatalf("Enqueue timeout job: %v", err)
	}

	status, summary, _ := waitForStatus(t, store, timeoutExecID, 8*time.Second)
	if status != "timeout" {
		t.Fatalf("expected status=timeout, got %q", status)
	}
	if !strings.Contains(summary, "### Execution Summary") || !strings.Contains(summary, "starting sleep") {
		t.Fatalf("expected fallback summary with last lines, got: %q", summary)
	}

	// 2. Manual graceful stop test (spawns child process in same PGID)
	stopDir := filepath.Join(dir, "scripts", "stop-job")
	_ = os.MkdirAll(stopDir, 0o700)
	stopPy := `import subprocess, time
p = subprocess.Popen(["python3", "-c", "import time; time.sleep(30)"])
print("spawned child", p.pid, flush=True)
time.sleep(30)
`
	_ = os.WriteFile(filepath.Join(stopDir, "main.py"), []byte(stopPy), 0o600)

	stopScriptID := insertTestScript(t, store, "stop-job", stopDir, "main.py", 30)
	stopExecID, err := pool.Enqueue(ctx, stopScriptID, "web", "")
	if err != nil {
		t.Fatalf("Enqueue stop job: %v", err)
	}

	// Wait briefly until running, then stop it.
	time.Sleep(350 * time.Millisecond)
	if err := pool.StopExecution(ctx, stopExecID); err != nil {
		t.Fatalf("StopExecution() error = %v", err)
	}

	stopStatus, _, _ := waitForStatus(t, store, stopExecID, 5*time.Second)
	if stopStatus != "stopped" {
		t.Fatalf("expected status=stopped, got %q", stopStatus)
	}
}
