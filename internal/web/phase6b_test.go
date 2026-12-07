package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/micro-orch/micro-orch/internal/auth"
	"github.com/micro-orch/micro-orch/internal/config"
	"github.com/micro-orch/micro-orch/internal/db"
	"github.com/micro-orch/micro-orch/internal/filemanager"
	"github.com/micro-orch/micro-orch/internal/runner"
	"github.com/micro-orch/micro-orch/internal/secrets"
)

func TestPhase6BTemplatesCycleGuardSSEAndDebugContext(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	store, err := db.Open(filepath.Join(dir, "p6b.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()
	_ = store.Migrate(ctx)

	masterKey, _ := secrets.LoadOrGenerateMasterKey(filepath.Join(dir, "master.key"))
	vault := secrets.NewVault(store, masterKey)
	fm, _ := filemanager.New(dir)
	defer fm.Close()
	pool, _ := runner.NewPool(store, vault, runner.PoolConfig{
		DataDir: dir,
		LogsDir: filepath.Join(dir, "storage", "logs"),
		TempDir: filepath.Join(dir, "temp"),
	})

	// Seed admin without TOTP for quick session creation in this test.
	passHash, _ := auth.HashPassword("AdminPass#2026")
	_, _ = store.Write().ExecContext(ctx, `
INSERT INTO users (username, password_hash, created_at) VALUES ('admin', ?, ?)`,
		passHash, time.Now().UTC().Unix())

	srv, err := NewServer(Deps{
		Version:   "v1.0.0",
		DataDir:   dir,
		MasterKey: masterKey,
		Store:     store,
		Settings:  config.NewSettingsStore(store),
		Vault:     vault,
		Pool:      pool,
		Files:     fm,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Login to get session cookie.
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"AdminPass#2026"}`)))
	cookie := loginRec.Result().Cookies()[0]

	// 1. GET /api/templates returns all 4 built-in templates.
	tplReq := httptest.NewRequest(http.MethodGet, "/api/templates", nil)
	tplReq.AddCookie(cookie)
	tplRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(tplRec, tplReq)
	if tplRec.Code != http.StatusOK || !strings.Contains(tplRec.Body.String(), "uptime-monitor") {
		t.Fatalf("expected 4 templates, got %d %s", tplRec.Code, tplRec.Body.String())
	}

	// 2. Create two scripts from templates (A and B).
	createTpl := func(tplID, name string) int64 {
		body, _ := json.Marshal(map[string]string{"template_id": tplID, "name": name})
		req := httptest.NewRequest(http.MethodPost, "/api/scripts/from-template", bytes.NewReader(body))
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create from template %s failed: %d %s", tplID, rec.Code, rec.Body.String())
		}
		var out struct{ ID int64 `json:"id"` }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.ID
	}
	idA := createTpl("uptime-monitor", "job-a")
	idB := createTpl("temp-cleaner", "job-b")

	// 3. Link A -> B (200), then attempt B -> A cycle (must reject with 400).
	cfgA := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/scripts/%d/config", idA),
		strings.NewReader(fmt.Sprintf(`{"trigger_type":"manual","on_success_script_id":%d}`, idB)))
	cfgA.AddCookie(cookie)
	recA := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recA, cfgA)
	if recA.Code != http.StatusOK {
		t.Fatalf("expected A->B config 200, got %d %s", recA.Code, recA.Body.String())
	}

	cfgB := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/scripts/%d/config", idB),
		strings.NewReader(fmt.Sprintf(`{"trigger_type":"manual","on_success_script_id":%d}`, idA)))
	cfgB.AddCookie(cookie)
	recB := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recB, cfgB)
	if recB.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting circular chain B->A, got %d", recB.Code)
	}

	// 4. Reject invalid input key in /run (ORCH_INPUT_ guard).
	badRun := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/scripts/%d/run", idA),
		strings.NewReader(`{"inputs":{"BAD;KEY":"val"}}`))
	badRun.AddCookie(cookie)
	badRunRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRunRec, badRun)
	if badRunRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid input key, got %d", badRunRec.Code)
	}

	// 5. Seed a completed execution with redacted log -> test Debug Context + SSE Stream.
	logPath := filepath.Join(dir, "storage", "logs", "99.log")
	_ = os.WriteFile(logPath, []byte("line 1\nsecret=[REDACTED]\n"), 0o600)
	now := time.Now().UTC().Unix()
	res, _ := store.Write().ExecContext(ctx, `
INSERT INTO executions (script_id, trigger_source, status, exit_code, log_file_path, progress_pct, started_at, finished_at, created_at)
VALUES (?, 'web', 'failed', 1, ?, 100, ?, ?, ?)`, idA, logPath, now-5, now, now)
	execID, _ := res.LastInsertId()

	dbgReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/executions/%d/debug-context", execID), nil)
	dbgReq.AddCookie(cookie)
	dbgRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dbgRec, dbgReq)
	if dbgRec.Code != http.StatusOK || !strings.Contains(dbgRec.Body.String(), "[REDACTED]") {
		t.Fatalf("unexpected debug-context: %d %s", dbgRec.Code, dbgRec.Body.String())
	}

	sseReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/executions/%d/stream", execID), nil)
	sseReq.AddCookie(cookie)
	sseRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sseRec, sseReq)
	if sseRec.Code != http.StatusOK || !strings.Contains(sseRec.Header().Get("Content-Type"), "text/event-stream") || !strings.Contains(sseRec.Body.String(), `"type":"done"`) {
		t.Fatalf("unexpected SSE stream response: %d ct=%q body=%q", sseRec.Code, sseRec.Header().Get("Content-Type"), sseRec.Body.String())
	}
}
