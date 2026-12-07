package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/micro-orch/micro-orch/internal/auth"
	"github.com/micro-orch/micro-orch/internal/config"
	"github.com/micro-orch/micro-orch/internal/db"
	"github.com/micro-orch/micro-orch/internal/filemanager"
	"github.com/micro-orch/micro-orch/internal/metrics"
	"github.com/micro-orch/micro-orch/internal/runner"
	"github.com/micro-orch/micro-orch/internal/secrets"
)

func TestWebAuthCSRFWebhookAndEmbeddedUI(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	store, err := db.Open(filepath.Join(dir, "web.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	masterKey, _ := secrets.LoadOrGenerateMasterKey(filepath.Join(dir, "master.key"))
	vault := secrets.NewVault(store, masterKey)
	fm, err := filemanager.New(dir)
	if err != nil {
		t.Fatalf("filemanager.New: %v", err)
	}
	defer fm.Close()

	pool, err := runner.NewPool(store, vault, runner.PoolConfig{
		LogsDir: filepath.Join(dir, "storage", "logs"),
		TempDir: filepath.Join(dir, "temp"),
	})
	if err != nil {
		t.Fatalf("runner.NewPool: %v", err)
	}

	// Seed admin user with Argon2id + TOTP 2FA.
	passHash, _ := auth.HashPassword("AdminPass#2026")
	totpSecret, _ := auth.GenerateTOTPSecret()
	totpEnc, _ := secrets.EncryptAESGCM(masterKey, []byte(totpSecret))
	_, err = store.Write().ExecContext(ctx, `
INSERT INTO users (username, password_hash, totp_secret_enc, created_at) VALUES ('admin', ?, ?, ?)`,
		passHash, totpEnc, time.Now().UTC().Unix())
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}

	srv, err := NewServer(Deps{
		Version:   "v1.0.0-test",
		DataDir:   dir,
		MasterKey: masterKey,
		Store:     store,
		Settings:  config.NewSettingsStore(store),
		Vault:     vault,
		Pool:      pool,
		Metrics:   metrics.NewCollector(store, dir, nil, false),
		Files:     fm,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Embedded UI serves index.html cleanly.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Micro-Orch") {
		t.Fatalf("expected embedded index.html, got status=%d", rec.Code)
	}

	// 2. Cross-origin POST must be blocked by Go's http.CrossOriginProtection (403).
	csrfReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	csrfReq.Header.Set("Sec-Fetch-Site", "cross-site")
	csrfReq.Header.Set("Origin", "https://evil.example")
	csrfRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from CrossOriginProtection, got %d", csrfRec.Code)
	}

	// 3. Login with Argon2id + live TOTP code.
	code, _ := auth.GenerateTOTPCode(totpSecret, time.Now().UTC())
	loginBody, _ := json.Marshal(map[string]string{
		"username":  "admin",
		"password":  "AdminPass#2026",
		"totp_code": code,
	})
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(loginBody)))
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected login 200, got %d (%s)", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie after login")
	}

	// 4. Create webhook script via authenticated API.
	createBody := `{"name":"hook-demo","trigger_type":"webhook","code":"print('ok')"}`
	createReq := httptest.NewRequest(http.MethodPost, "/api/scripts", strings.NewReader(createBody))
	createReq.AddCookie(cookies[0])
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating script, got %d (%s)", createRec.Code, createRec.Body.String())
	}
	var created struct {
		ID           int64  `json:"id"`
		WebhookToken string `json:"webhook_token"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	if created.ID == 0 || created.WebhookToken == "" {
		t.Fatalf("expected script id & webhook_token, got %+v", created)
	}

	// 5. Trigger webhook from cross-site client using Bearer token (bypasses CSRF, enforces Bearer auth).
	whURL := fmt.Sprintf("/api/webhooks/%d", created.ID)
	badWH := httptest.NewRequest(http.MethodPost, whURL, strings.NewReader(`{"event":"ping"}`))
	badWH.Header.Set("Authorization", "Bearer wrong-token")
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, badWH)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad webhook token, got %d", badRec.Code)
	}

	okWH := httptest.NewRequest(http.MethodPost, whURL, strings.NewReader(`{"event":"ping"}`))
	okWH.Header.Set("Origin", "https://external-hook.example")
	okWH.Header.Set("Sec-Fetch-Site", "cross-site")
	okWH.Header.Set("Authorization", "Bearer "+created.WebhookToken)
	okRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okRec, okWH)
	if okRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid webhook trigger, got %d (%s)", okRec.Code, okRec.Body.String())
	}
}
