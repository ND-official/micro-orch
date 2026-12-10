package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/micro-orch/micro-orch/internal/auth"
	"github.com/micro-orch/micro-orch/internal/config"
	"github.com/micro-orch/micro-orch/internal/db"
	"github.com/micro-orch/micro-orch/internal/filemanager"
	"github.com/micro-orch/micro-orch/internal/metrics"
	"github.com/micro-orch/micro-orch/internal/notify"
	"github.com/micro-orch/micro-orch/internal/runner"
	"github.com/micro-orch/micro-orch/internal/scheduler"
	"github.com/micro-orch/micro-orch/internal/secrets"
	"github.com/micro-orch/micro-orch/internal/tunnel"
)

//go:embed all:static
var staticFS embed.FS

// Deps bundles all core Micro-Orch subsystems wired into the HTTP server.
type Deps struct {
	Version    string
	DataDir    string
	MasterKey  []byte
	Store      *db.DB
	Settings   *config.SettingsStore
	Vault      *secrets.Vault
	Pool       *runner.Pool
	Scheduler  *scheduler.Scheduler
	Metrics    *metrics.Collector
	Files      *filemanager.Manager
	Dispatcher *notify.Dispatcher
	Tunnel            *tunnel.Client
	OnSettingsChanged func(context.Context)
	OnScriptsChanged  func()
	OnRestart         func()
}

// Server exposes the embedded dashboard UI and authenticated JSON API.
type Server struct {
	deps          Deps
	sessions      *auth.SessionManager
	limiter       *auth.RateLimiter
	pendingTOTPMu sync.Mutex
	pendingTOTP   map[int64]string
	handler       http.Handler
}

// NewServer creates the HTTP handler protected by Go's stdlib http.CrossOriginProtection.
func NewServer(deps Deps) (*Server, error) {
	if deps.Version == "" {
		deps.Version = "v1.0.0"
	}
	s := &Server{
		deps:        deps,
		sessions:    auth.NewSessionManager(auth.DefaultSessionTTL),
		limiter:     auth.NewRateLimiter(auth.MaxFailedAttempts, auth.DefaultLockoutWindow),
		pendingTOTP: make(map[int64]string),
	}

	mux := http.NewServeMux()

	// Auth endpoints
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/auth/me", s.requireAuth(s.handleMe))
	mux.HandleFunc("PUT /api/auth/account", s.requireAuth(s.handleUpdateAccount))
	mux.HandleFunc("GET /api/auth/2fa/status", s.requireAuth(s.handle2FAStatus))
	mux.HandleFunc("POST /api/auth/2fa/setup", s.requireAuth(s.handle2FASetup))
	mux.HandleFunc("POST /api/auth/2fa/verify", s.requireAuth(s.handle2FAVerify))
	mux.HandleFunc("POST /api/auth/2fa/disable", s.requireAuth(s.handle2FADisable))

	// Public per-script Bearer-token webhook trigger
	mux.HandleFunc("POST /api/webhooks/{id}", s.handleWebhookTrigger)

	// Tab 1: Metrics & System
	mux.HandleFunc("GET /api/metrics/overview", s.requireAuth(s.handleMetricsOverview))
	mux.HandleFunc("POST /api/system/restart", s.requireAuth(s.handleSystemRestart))

	// Tab 2: Scripts, Templates, Config & Git Sync
	mux.HandleFunc("GET /api/templates", s.requireAuth(s.handleListTemplates))
	mux.HandleFunc("GET /api/scripts", s.requireAuth(s.handleListScripts))
	mux.HandleFunc("POST /api/scripts", s.requireAuth(s.handleCreateScript))
	mux.HandleFunc("POST /api/scripts/from-template", s.requireAuth(s.handleCreateFromTemplate))
	mux.HandleFunc("PUT /api/scripts/{id}/config", s.requireAuth(s.handleUpdateScriptConfig))
	mux.HandleFunc("POST /api/scripts/{id}/run", s.requireAuth(s.handleRunScript))
	mux.HandleFunc("POST /api/scripts/{id}/sync", s.requireAuth(s.handleSyncScriptGit))
	mux.HandleFunc("DELETE /api/scripts/{id}", s.requireAuth(s.handleDeleteScript))

	// Tab 3: File Manager (os.Root sandboxed)
	mux.HandleFunc("GET /api/files/list", s.requireAuth(s.handleFilesList))
	mux.HandleFunc("GET /api/files/preview", s.requireAuth(s.handleFilesPreview))
	mux.HandleFunc("GET /api/files/download", s.requireAuth(s.handleFilesDownload))
	mux.HandleFunc("POST /api/files/upload", s.requireAuth(s.handleFilesUpload))
	mux.HandleFunc("POST /api/files/mkdir", s.requireAuth(s.handleFilesMkdir))
	mux.HandleFunc("DELETE /api/files", s.requireAuth(s.handleFilesDelete))

	// Tab 4: Secrets & Variables Vault
	mux.HandleFunc("GET /api/secrets", s.requireAuth(s.handleListSecrets))
	mux.HandleFunc("POST /api/secrets", s.requireAuth(s.handleUpsertSecret))
	mux.HandleFunc("DELETE /api/secrets/{id}", s.requireAuth(s.handleDeleteSecret))
	mux.HandleFunc("POST /api/secrets/reveal/request", s.requireAuth(s.handleRevealRequest))
	mux.HandleFunc("POST /api/secrets/reveal/complete", s.requireAuth(s.handleRevealComplete))
	mux.HandleFunc("POST /api/secrets/export", s.requireAuth(s.handleVaultExport))

	// Tab 5: Executions, Live SSE Stream & Debug Context
	mux.HandleFunc("GET /api/executions", s.requireAuth(s.handleListExecutions))
	mux.HandleFunc("GET /api/executions/{id}/stream", s.requireAuth(s.handleExecutionStream))
	mux.HandleFunc("GET /api/executions/{id}/debug-context", s.requireAuth(s.handleDebugContext))
	mux.HandleFunc("POST /api/executions/{id}/stop", s.requireAuth(s.handleStopExecution))
	mux.HandleFunc("DELETE /api/executions", s.requireAuth(s.handleClearExecutions))

	// Tab 6: Settings
	mux.HandleFunc("GET /api/settings", s.requireAuth(s.handleGetSettings))
	mux.HandleFunc("PUT /api/settings", s.requireAuth(s.handlePutSettings))
	mux.HandleFunc("POST /api/settings/test-notification", s.requireAuth(s.handleTestNotification))

	// Embedded Static UI
	subFS, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, fmt.Errorf("web: embed static fs: %w", err)
	}
	mux.Handle("/", http.FileServer(http.FS(subFS)))

	// Zero-overhead stdlib CSRF defense (Go 1.25+ http.CrossOriginProtection).
	cop := http.NewCrossOriginProtection()
	cop.AddInsecureBypassPattern("/api/webhooks/")
	s.handler = cop.Handler(mux)

	return s, nil
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

type authedHandler func(http.ResponseWriter, *http.Request, auth.Session)

func (s *Server) requireAuth(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(auth.SessionCookieName)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		sess, ok := s.sessions.Validate(cookie.Value)
		if !ok {
			writeError(w, http.StatusUnauthorized, "session expired")
			return
		}
		next(w, r, sess)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if allowed, retryAfter := s.limiter.Allow(ip); !allowed {
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("too many attempts; retry in %s", retryAfter.Round(time.Second)))
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	var userID int64
	var passHash, recoveryJSON string
	var totpEnc []byte
	err := s.deps.Store.Read().QueryRowContext(r.Context(),
		`SELECT id, password_hash, totp_secret_enc, recovery_codes_hash FROM users WHERE username = ?`,
		strings.TrimSpace(req.Username),
	).Scan(&userID, &passHash, &totpEnc, &recoveryJSON)
	if err != nil {
		s.limiter.RecordFailure(ip)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	ok, err := auth.VerifyPassword(req.Password, passHash)
	if err != nil || !ok {
		s.limiter.RecordFailure(ip)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if len(totpEnc) > 0 && len(s.deps.MasterKey) == secrets.MasterKeySize {
		totpSecretBytes, err := secrets.DecryptAESGCM(s.deps.MasterKey, totpEnc)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "2fa verification unavailable")
			return
		}
		totpSecret := string(totpSecretBytes)
		if !auth.VerifyTOTPCode(totpSecret, req.TOTPCode, time.Now().UTC()) {
			var hashes []string
			_ = json.Unmarshal([]byte(recoveryJSON), &hashes)
			matched, remaining := auth.ConsumeRecoveryCode(req.TOTPCode, hashes)
			if !matched {
				s.limiter.RecordFailure(ip)
				writeError(w, http.StatusUnauthorized, "invalid 2FA code")
				return
			}
			remBytes, _ := json.Marshal(remaining)
			_, _ = s.deps.Store.Write().ExecContext(r.Context(),
				`UPDATE users SET recovery_codes_hash = ? WHERE id = ?`, string(remBytes), userID)
		}
	}

	s.limiter.RecordSuccess(ip)
	tok, _, err := s.sessions.Create(userID, strings.TrimSpace(req.Username))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	auth.SetSessionCookie(w, tok, auth.DefaultSessionTTL, r.TLS != nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(auth.SessionCookieName); err == nil {
		s.sessions.Revoke(cookie.Value)
	}
	auth.ClearSessionCookie(w, r.TLS != nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, _ *http.Request, sess auth.Session) {
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":  sess.UserID,
		"username": sess.Username,
		"version":  s.deps.Version,
	})
}

func (s *Server) handleMetricsOverview(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	rangeKey := r.URL.Query().Get("range")
	if rangeKey == "" {
		rangeKey = "1h"
	}

	now := time.Now().UTC()
	var samples []metrics.Sample
	if s.deps.Metrics != nil {
		samples, _ = s.deps.Metrics.QueryRange(r.Context(), rangeKey, now)
	}

	var latest metrics.Sample
	if len(samples) > 0 {
		latest = samples[len(samples)-1]
	} else if s.deps.Metrics != nil {
		latest = s.deps.Metrics.Snapshot()
	}

	var ramPct, diskPct float64
	if latest.RAMTotalMB > 0 {
		ramPct = (latest.RAMUsedMB / latest.RAMTotalMB) * 100
	}
	if latest.DiskTotalGB > 0 {
		diskPct = (latest.DiskUsedGB / latest.DiskTotalGB) * 100
	}

	var total24h, failed24h int
	since24h := now.Add(-24 * time.Hour).Unix()
	_ = s.deps.Store.Read().QueryRowContext(r.Context(),
		`SELECT COUNT(1), COALESCE(SUM(CASE WHEN status IN ('failed','timeout') THEN 1 ELSE 0 END), 0)
		 FROM executions WHERE created_at >= ?`, since24h,
	).Scan(&total24h, &failed24h)

	schedAlive := s.deps.Scheduler != nil && s.deps.Scheduler.IsAlive()
	botAlive := s.deps.Dispatcher != nil && s.deps.Dispatcher.Count() > 0
	tunnelAlive := s.deps.Tunnel != nil && s.deps.Tunnel.IsConnected()

	health := metrics.ComputeHealth(metrics.HealthInput{
		RAMPct:        ramPct,
		CPU5MinAvgPct: latest.CPUPct,
		DiskPct:       diskPct,
		FailedRuns24h: failed24h,
		TotalRuns24h:  total24h,
	})

	var scriptsCount int
	_ = s.deps.Store.Read().QueryRowContext(r.Context(), `SELECT COUNT(1) FROM scripts`).Scan(&scriptsCount)

	writeJSON(w, http.StatusOK, map[string]any{
		"health": health,
		"latest": latest,
		"host": map[string]any{
			"cpu_cores":       runtime.NumCPU(),
			"os":              runtime.GOOS,
			"arch":            runtime.GOARCH,
			"total_runs_24h":  total24h,
			"failed_runs_24h": failed24h,
			"scripts_count":   scriptsCount,
		},
		"services": map[string]bool{
			"orchestrator": true,
			"scheduler":    schedAlive,
			"bot":          botAlive,
			"tunnel":       tunnelAlive,
		},
		"samples": samples,
	})
}

func (s *Server) handleSystemRestart(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	writeJSON(w, http.StatusOK, map[string]any{"restarting": true})
	if s.deps.OnRestart != nil {
		go func() {
			time.Sleep(250 * time.Millisecond)
			s.deps.OnRestart()
		}()
	}
}

func (s *Server) handleListScripts(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	rows, err := s.deps.Store.Read().QueryContext(r.Context(), `
SELECT s.id, s.name, s.folder_path, s.entry_file, s.trigger_type, s.cron_expr, s.timezone, s.enabled, s.next_run_at,
       s.inputs_schema_json, s.on_success_script_id, s.on_failure_script_id,
       s.max_retries, s.retry_backoff_sec, s.anomaly_threshold_sec,
       s.git_repo_url, s.git_branch, s.git_secret_id, s.last_synced_at,
       s.timeout_seconds, s.log_delivery,
       COALESCE((SELECT e.id FROM executions e WHERE e.script_id = s.id AND e.status IN ('running','queued') ORDER BY e.id DESC LIMIT 1), 0)
FROM scripts s ORDER BY s.id DESC`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	type item struct {
		ID                  int64  `json:"id"`
		Name                string `json:"name"`
		FolderPath          string `json:"folder_path"`
		EntryFile           string `json:"entry_file"`
		TriggerType         string `json:"trigger_type"`
		CronExpr            string `json:"cron_expr"`
		Timezone            string `json:"timezone"`
		Enabled             bool   `json:"enabled"`
		NextRunAt           *int64 `json:"next_run_at,omitempty"`
		InputsSchemaJSON    string `json:"inputs_schema_json"`
		OnSuccessScriptID   *int64 `json:"on_success_script_id,omitempty"`
		OnFailureScriptID   *int64 `json:"on_failure_script_id,omitempty"`
		MaxRetries          int    `json:"max_retries"`
		RetryBackoffSec     int    `json:"retry_backoff_sec"`
		AnomalyThresholdSec int    `json:"anomaly_threshold_sec"`
		GitRepoURL          string `json:"git_repo_url"`
		GitBranch           string `json:"git_branch"`
		GitSecretID         *int64 `json:"git_secret_id,omitempty"`
		LastSyncedAt        *int64 `json:"last_synced_at,omitempty"`
		TimeoutSeconds      int    `json:"timeout_seconds"`
		LogDelivery         string `json:"log_delivery"`
		IsRunning           bool   `json:"is_running"`
		RunningExecID       int64  `json:"running_exec_id,omitempty"`
		Requirements        string `json:"requirements"`
	}
	var out []item
	for rows.Next() {
		var it item
		var en int
		var next, onSucc, onFail, gitSec, lastSync sql.NullInt64
		if err := rows.Scan(
			&it.ID, &it.Name, &it.FolderPath, &it.EntryFile, &it.TriggerType,
			&it.CronExpr, &it.Timezone, &en, &next, &it.InputsSchemaJSON,
			&onSucc, &onFail, &it.MaxRetries, &it.RetryBackoffSec, &it.AnomalyThresholdSec,
			&it.GitRepoURL, &it.GitBranch, &gitSec, &lastSync,
			&it.TimeoutSeconds, &it.LogDelivery, &it.RunningExecID,
		); err == nil {
			it.Enabled = en == 1
			it.IsRunning = it.RunningExecID > 0
			if next.Valid {
				v := next.Int64
				it.NextRunAt = &v
			}
			if onSucc.Valid {
				v := onSucc.Int64
				it.OnSuccessScriptID = &v
			}
			if onFail.Valid {
				v := onFail.Int64
				it.OnFailureScriptID = &v
			}
			if gitSec.Valid {
				v := gitSec.Int64
				it.GitSecretID = &v
			}
			if lastSync.Valid {
				v := lastSync.Int64
				it.LastSyncedAt = &v
			}
			if it.FolderPath != "" {
				if reqBytes, err := os.ReadFile(filepath.Join(it.FolderPath, "requirements.txt")); err == nil {
					if len(reqBytes) > 16*1024 {
						reqBytes = reqBytes[:16*1024]
					}
					it.Requirements = string(reqBytes)
				}
			}
			out = append(out, it)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateScript(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var req struct {
		Name        string `json:"name"`
		EntryFile   string `json:"entry_file"`
		TriggerType string `json:"trigger_type"`
		CronExpr    string `json:"cron_expr"`
		Timezone       string `json:"timezone"`
		Code           string `json:"code"`
		Requirements   string `json:"requirements"`
		TimeoutSeconds int    `json:"timeout_seconds"`
		LogDelivery    string `json:"log_delivery"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Name = sanitizeSlug(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "valid script name required")
		return
	}
	if req.EntryFile == "" {
		req.EntryFile = "main.py"
	}
	if req.TriggerType == "" {
		req.TriggerType = "manual"
	}
	if req.Timezone == "" {
		req.Timezone = "UTC"
	}

	relFolder := path.Join("scripts", req.Name)
	if s.deps.Files != nil {
		if err := s.deps.Files.MkdirAll(relFolder); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if req.Code != "" {
			if _, err := s.deps.Files.WriteStream(path.Join(relFolder, req.EntryFile), strings.NewReader(req.Code)); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		if strings.TrimSpace(req.Requirements) != "" {
			if _, err := s.deps.Files.WriteStream(path.Join(relFolder, "requirements.txt"), strings.NewReader(strings.TrimSpace(req.Requirements)+"\n")); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}

	var webhookToken, webhookHash string
	if req.TriggerType == "webhook" {
		raw := make([]byte, 24)
		_, _ = rand.Read(raw)
		webhookToken = hex.EncodeToString(raw)
		sum := sha256.Sum256([]byte(webhookToken))
		webhookHash = hex.EncodeToString(sum[:])
	}

	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	req.LogDelivery = normalizeLogDelivery(req.LogDelivery)

	absFolder := filepath.Join(s.deps.DataDir, filepath.FromSlash(relFolder))
	now := time.Now().UTC().Unix()
	res, err := s.deps.Store.Write().ExecContext(r.Context(), `
INSERT INTO scripts (name, folder_path, entry_file, trigger_type, cron_expr, timezone, webhook_token_hash, timeout_seconds, log_delivery, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		req.Name, absFolder, req.EntryFile, req.TriggerType, req.CronExpr, req.Timezone, webhookHash, req.TimeoutSeconds, req.LogDelivery, now, now,
	)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	id, _ := res.LastInsertId()
	resp := map[string]any{"id": id, "name": req.Name}
	if webhookToken != "" {
		resp["webhook_token"] = webhookToken
	}
	if s.deps.OnScriptsChanged != nil {
		s.deps.OnScriptsChanged()
	}
	writeJSON(w, http.StatusCreated, resp)
}

func normalizeLogDelivery(raw string) string {
	switch strings.TrimSpace(raw) {
	case "file_html", "file_md", "none":
		return strings.TrimSpace(raw)
	default:
		return "file_html"
	}
}

func (s *Server) handleRunScript(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid script id")
		return
	}

	var req struct {
		Inputs map[string]string `json:"inputs"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
	}

	execID, err := s.deps.Pool.EnqueueWithOptions(r.Context(), runner.EnqueueOptions{
		ScriptID:      id,
		TriggerSource: "web",
		Inputs:        req.Inputs,
	})
	if errors.Is(err, runner.ErrInvalidInputKey) || errors.Is(err, runner.ErrInputValueTooBig) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"execution_id": execID})
}

func (s *Server) handleDeleteScript(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid script id")
		return
	}
	var name string
	if err := s.deps.Store.Read().QueryRowContext(r.Context(), `SELECT name FROM scripts WHERE id = ?`, id).Scan(&name); err != nil {
		writeError(w, http.StatusNotFound, "script not found")
		return
	}
	_, _ = s.deps.Store.Write().ExecContext(r.Context(), `DELETE FROM scripts WHERE id = ?`, id)
	if s.deps.Files != nil && name != "" {
		_ = s.deps.Files.Delete(path.Join("scripts", name))
	}
	if s.deps.OnScriptsChanged != nil {
		s.deps.OnScriptsChanged()
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleWebhookTrigger(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid script id")
		return
	}

	authHdr := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHdr, "Bearer ") {
		writeError(w, http.StatusUnauthorized, "missing bearer token")
		return
	}
	rawToken := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))

	var storedHash string
	err = s.deps.Store.Read().QueryRowContext(r.Context(),
		`SELECT webhook_token_hash FROM scripts WHERE id = ? AND trigger_type = 'webhook' AND enabled = 1`, id,
	).Scan(&storedHash)
	if err != nil || storedHash == "" {
		writeError(w, http.StatusUnauthorized, "webhook not enabled")
		return
	}

	sum := sha256.Sum256([]byte(rawToken))
	gotHash := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(storedHash)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid webhook token")
		return
	}

	payloadBytes, _ := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	execID, err := s.deps.Pool.Enqueue(r.Context(), id, "webhook", string(payloadBytes))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"execution_id": execID})
}

func (s *Server) handleFilesList(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	entries, err := s.deps.Files.List(r.URL.Query().Get("path"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleFilesPreview(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	prev, err := s.deps.Files.ReadPreview(r.URL.Query().Get("path"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, prev)
}

func (s *Server) handleFilesDownload(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	rel := r.URL.Query().Get("path")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", path.Base(rel)))
	if _, err := s.deps.Files.ReadStream(rel, w); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

func (s *Server) handleFilesUpload(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	rel := r.URL.Query().Get("path")
	n, err := s.deps.Files.WriteStream(rel, r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bytes": n})
}

func (s *Server) handleFilesMkdir(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.deps.Files.MkdirAll(req.Path); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleFilesDelete(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	if err := s.deps.Files.Delete(r.URL.Query().Get("path")); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	list, err := s.deps.Vault.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleUpsertSecret(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var req struct {
		KeyName  string `json:"key_name"`
		Value    string `json:"value"`
		IsSecret bool   `json:"is_secret"`
		Scope    string `json:"scope"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	id, err := s.deps.Vault.Set(r.Context(), req.KeyName, req.Value, req.IsSecret, req.Scope)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := s.deps.Vault.Delete(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleRevealRequest(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var req struct {
		SecretID int64 `json:"secret_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	tok, readyAt, err := s.deps.Vault.RequestReveal(sess.UserID, req.SecretID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":    tok,
		"ready_at": readyAt.UTC().Unix(),
	})
}

func (s *Server) handleRevealComplete(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	val, err := s.deps.Vault.CompleteReveal(r.Context(), sess.UserID, req.Token, clientIP(r))
	if errors.Is(err, secrets.ErrRevealTooEarly) {
		writeError(w, http.StatusTooEarly, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": val})
}

func (s *Server) handleVaultExport(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var req struct {
		MasterPassword string `json:"master_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	data, err := s.deps.Vault.ExportEncryptedBackup(r.Context(), req.MasterPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="micro-orch-vault-backup.json"`)
	_, _ = w.Write(data)
}

func (s *Server) handleListExecutions(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	rows, err := s.deps.Store.Read().QueryContext(r.Context(), `
SELECT e.id, e.script_id, s.name, e.trigger_source, e.status, COALESCE(e.exit_code, 0),
       e.summary_md, e.peak_ram_mb, e.progress_pct, e.progress_msg, e.attempt_number, e.chain_depth, e.created_at
FROM executions e
JOIN scripts s ON s.id = e.script_id
ORDER BY e.id DESC LIMIT 100`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	type item struct {
		ID            int64   `json:"id"`
		ScriptID      int64   `json:"script_id"`
		ScriptName    string  `json:"script_name"`
		TriggerSource string  `json:"trigger_source"`
		Status        string  `json:"status"`
		ExitCode      int     `json:"exit_code"`
		SummaryMD     string  `json:"summary_md"`
		PeakRAMMB     float64 `json:"peak_ram_mb"`
		ProgressPct   int     `json:"progress_pct"`
		ProgressMsg   string  `json:"progress_msg"`
		AttemptNumber int     `json:"attempt_number"`
		ChainDepth    int     `json:"chain_depth"`
		CreatedAt     int64   `json:"created_at"`
	}
	var out []item
	for rows.Next() {
		var it item
		if err := rows.Scan(
			&it.ID, &it.ScriptID, &it.ScriptName, &it.TriggerSource, &it.Status, &it.ExitCode,
			&it.SummaryMD, &it.PeakRAMMB, &it.ProgressPct, &it.ProgressMsg,
			&it.AttemptNumber, &it.ChainDepth, &it.CreatedAt,
		); err == nil {
			out = append(out, it)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleStopExecution(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid execution id")
		return
	}
	if err := s.deps.Pool.StopExecution(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
}

func (s *Server) handleClearExecutions(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	_, err := s.deps.Store.Write().ExecContext(r.Context(),
		`DELETE FROM executions WHERE status NOT IN ('queued', 'running')`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cleared": true})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	all, err := s.deps.Settings.GetAll(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if strings.TrimSpace(all["telegram_token"]) != "" {
		all["telegram_token_set"] = "true"
	} else {
		all["telegram_token_set"] = "false"
	}
	if strings.TrimSpace(all["cf_tunnel_secret"]) != "" {
		all["cf_tunnel_secret_set"] = "true"
	} else {
		all["cf_tunnel_secret_set"] = "false"
	}
	delete(all, "telegram_token")
	delete(all, "cf_tunnel_secret")
	writeJSON(w, http.StatusOK, all)
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body map[string]string
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	for k, v := range body {
		if k == "telegram_token_set" || k == "cf_tunnel_secret_set" {
			continue
		}
		if (k == "telegram_token" || k == "cf_tunnel_secret") && strings.TrimSpace(v) == "" {
			continue
		}
		if err := s.deps.Settings.Set(r.Context(), k, strings.TrimSpace(v)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if s.deps.OnSettingsChanged != nil {
		s.deps.OnSettingsChanged(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"saved": true})
}

func sanitizeSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteByte('-')
		}
	}
	return b.String()
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
