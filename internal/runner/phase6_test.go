package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestInputValidationAndInlineParser(t *testing.T) {
	// Valid inputs get ORCH_INPUT_ prefix.
	env, err := ValidateAndBuildInputEnv(map[string]string{
		"target_url": "https://example.com",
		"ROWS":       "1000",
	})
	if err != nil || len(env) != 2 {
		t.Fatalf("expected 2 valid input envs, got %v err=%v", env, err)
	}

	// Reject dangerous keys / invalid characters.
	if _, err := ValidateAndBuildInputEnv(map[string]string{"LD_PRELOAD;rm": "/tmp/x"}); !errors.Is(err, ErrInvalidInputKey) {
		t.Fatalf("expected ErrInvalidInputKey, got %v", err)
	}
	if _, err := ValidateAndBuildInputEnv(map[string]string{"BIG": strings.Repeat("a", MaxInputValueSize+1)}); !errors.Is(err, ErrInputValueTooBig) {
		t.Fatalf("expected ErrInputValueTooBig, got %v", err)
	}

	// Stateless single-line bot arg parser.
	parsed := ParseInlineRunArgs([]string{"url=https://a.com", "quality=720p", "bad-key=1"})
	if parsed["URL"] != "https://a.com" || parsed["QUALITY"] != "720p" || len(parsed) != 2 {
		t.Fatalf("unexpected inline parsed args: %+v", parsed)
	}
}

func TestOrchSDKProgressNotifyInputsAndChaining(t *testing.T) {
	ctx := context.Background()
	pool, store, vault, dir := setupTestPool(t, 2)

	var midRunCount atomic.Int32
	var lastMsg atomic.Value
	pool.onMidRunNotify = func(_ int64, _ string, msg string) {
		midRunCount.Add(1)
		lastMsg.Store(msg)
	}

	_, _ = vault.Set(ctx, "SECRET_VAL", "super-secret-xyz", true, "global")

	// Script A: uses `import orch` for progress, input, redacted notify, summary, and triggers Script B on success.
	dirA := filepath.Join(dir, "scripts", "script-a")
	_ = os.MkdirAll(dirA, 0o700)
	codeA := `import os, orch
val = orch.input("USER_NAME", "guest")
orch.progress(50, "halfway for " + val)
orch.notify("alert with " + os.environ.get("SECRET_VAL", ""))
orch.progress(100, "done")
orch.summary("Built for " + val)
`
	_ = os.WriteFile(filepath.Join(dirA, "main.py"), []byte(codeA), 0o600)

	// Script B: chained child that verifies ORCH_PARENT_EXEC_ID and ORCH_PARENT_STATUS.
	dirB := filepath.Join(dir, "scripts", "script-b")
	_ = os.MkdirAll(dirB, 0o700)
	codeB := `import os, orch
orch.summary("Parent=" + os.environ.get("ORCH_PARENT_STATUS", ""))
`
	_ = os.WriteFile(filepath.Join(dirB, "main.py"), []byte(codeB), 0o600)

	idB := insertTestScript(t, store, "script-b", dirB, "main.py", 10)
	idA := insertTestScript(t, store, "script-a", dirA, "main.py", 10)

	// Link A -> B (valid), and verify B -> A cycle is rejected.
	if err := ValidateChainNoCycle(ctx, store, idA, &idB, nil); err != nil {
		t.Fatalf("expected A->B to be valid, got %v", err)
	}
	_, _ = store.Write().ExecContext(ctx, `UPDATE scripts SET on_success_script_id = ? WHERE id = ?`, idB, idA)

	if err := ValidateChainNoCycle(ctx, store, idB, &idA, nil); !errors.Is(err, ErrChainCycle) {
		t.Fatalf("expected B->A cycle to be rejected with ErrChainCycle, got %v", err)
	}

	execA, err := pool.EnqueueWithOptions(ctx, EnqueueOptions{
		ScriptID:      idA,
		TriggerSource: "web",
		Inputs:        map[string]string{"USER_NAME": "Nimal"},
	})
	if err != nil {
		t.Fatalf("EnqueueWithOptions: %v", err)
	}

	statusA, summaryA, _ := waitForStatus(t, store, execA, 10*time.Second)
	if statusA != "success" || !strings.Contains(summaryA, "Built for Nimal") {
		t.Fatalf("unexpected script A result: status=%q summary=%q", statusA, summaryA)
	}

	// Verify progress was persisted in DB.
	var pct int
	var pmsg string
	_ = store.Read().QueryRowContext(ctx, `SELECT progress_pct, progress_msg FROM executions WHERE id = ?`, execA).Scan(&pct, &pmsg)
	if pct != 100 || pmsg != "done" {
		t.Fatalf("expected progress 100/done, got %d/%q", pct, pmsg)
	}

	// Verify mid-run notify redacted the secret!
	time.Sleep(100 * time.Millisecond)
	if midRunCount.Load() != 1 {
		t.Fatalf("expected 1 mid-run notify, got %d", midRunCount.Load())
	}
	if msg, _ := lastMsg.Load().(string); strings.Contains(msg, "super-secret-xyz") || !strings.Contains(msg, "[REDACTED]") {
		t.Fatalf("mid-run notify failed to redact secret: %q", msg)
	}

	// Verify chained Script B automatically ran with chain_depth=1.
	deadline := time.Now().Add(5 * time.Second)
	var execB int64
	for time.Now().Before(deadline) {
		err := store.Read().QueryRowContext(ctx,
			`SELECT id FROM executions WHERE script_id = ? AND chain_depth = 1 LIMIT 1`, idB,
		).Scan(&execB)
		if err == nil && execB > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if execB == 0 {
		t.Fatal("expected chained script B to be enqueued automatically")
	}
	statusB, summaryB, _ := waitForStatus(t, store, execB, 8*time.Second)
	if statusB != "success" || !strings.Contains(summaryB, "Parent=success") {
		t.Fatalf("unexpected chained script B result: status=%q summary=%q", statusB, summaryB)
	}
}

func TestAutoRetryExponentialBackoff(t *testing.T) {
	ctx := context.Background()
	pool, store, _, dir := setupTestPool(t, 1)

	dirFail := filepath.Join(dir, "scripts", "flaky")
	_ = os.MkdirAll(dirFail, 0o700)
	_ = os.WriteFile(filepath.Join(dirFail, "main.py"), []byte("import sys\nprint('fail once')\nsys.exit(1)\n"), 0o600)

	id := insertTestScript(t, store, "flaky", dirFail, "main.py", 10)
	_, _ = store.Write().ExecContext(ctx, `UPDATE scripts SET max_retries = 1, retry_backoff_sec = 1 WHERE id = ?`, id)

	exec1, err := pool.Enqueue(ctx, id, "cron", "")
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	status1, _, _ := waitForStatus(t, store, exec1, 8*time.Second)
	if status1 != "failed" {
		t.Fatalf("expected attempt 1 failed, got %q", status1)
	}

	// Wait for attempt 2 retry to be scheduled and finish.
	deadline := time.Now().Add(6 * time.Second)
	var exec2 int64
	for time.Now().Before(deadline) {
		if err := store.Read().QueryRowContext(ctx,
			`SELECT id FROM executions WHERE script_id = ? AND attempt_number = 2 LIMIT 1`, id,
		).Scan(&exec2); err == nil && exec2 > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if exec2 == 0 {
		t.Fatal("expected retry attempt 2 to be automatically queued")
	}
}
