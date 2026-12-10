package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/micro-orch/micro-orch/internal/auth"
	"github.com/micro-orch/micro-orch/internal/gitsync"
	"github.com/micro-orch/micro-orch/internal/runner"
	"github.com/micro-orch/micro-orch/internal/secrets"
	"github.com/micro-orch/micro-orch/internal/templates"
)

func (s *Server) handleListTemplates(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	writeJSON(w, http.StatusOK, templates.List())
}

func (s *Server) handleCreateFromTemplate(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var req struct {
		TemplateID string `json:"template_id"`
		Name       string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	tpl, ok := templates.Get(strings.TrimSpace(req.TemplateID))
	if !ok {
		writeError(w, http.StatusNotFound, "template not found")
		return
	}
	name := sanitizeSlug(req.Name)
	if name == "" {
		name = tpl.Name
	}

	relFolder := path.Join("scripts", name)
	if s.deps.Files != nil {
		if err := s.deps.Files.MkdirAll(relFolder); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if _, err := s.deps.Files.WriteStream(path.Join(relFolder, "main.py"), strings.NewReader(tpl.Code)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	absFolder := filepath.Join(s.deps.DataDir, filepath.FromSlash(relFolder))
	now := time.Now().UTC().Unix()
	res, err := s.deps.Store.Write().ExecContext(r.Context(), `
INSERT INTO scripts (
	name, folder_path, entry_file, trigger_type, cron_expr, timezone,
	inputs_schema_json, log_delivery, created_at, updated_at
) VALUES (?, ?, 'main.py', ?, ?, 'UTC', ?, 'file_html', ?, ?)`,
		name, absFolder, tpl.TriggerType, tpl.CronExpr, tpl.InputsSchemaJSON, now, now,
	)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	id, _ := res.LastInsertId()
	if s.deps.OnScriptsChanged != nil {
		s.deps.OnScriptsChanged()
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":          id,
		"name":        name,
		"template_id": tpl.ID,
	})
}

func (s *Server) handleUpdateScriptConfig(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid script id")
		return
	}

	var req struct {
		TriggerType         string `json:"trigger_type"`
		CronExpr            string `json:"cron_expr"`
		Timezone            string `json:"timezone"`
		InputsSchemaJSON    string `json:"inputs_schema_json"`
		OnSuccessScriptID   *int64 `json:"on_success_script_id"`
		OnFailureScriptID   *int64 `json:"on_failure_script_id"`
		MaxRetries          int    `json:"max_retries"`
		RetryBackoffSec     int    `json:"retry_backoff_sec"`
		AnomalyThresholdSec int    `json:"anomaly_threshold_sec"`
		GitRepoURL          string `json:"git_repo_url"`
		GitBranch           string  `json:"git_branch"`
		GitSecretID         *int64  `json:"git_secret_id"`
		TimeoutSeconds      int     `json:"timeout_seconds"`
		LogDelivery         string  `json:"log_delivery"`
		Requirements        *string `json:"requirements"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	// Enforce save-time DFS cycle detection for Script Chaining.
	if err := runner.ValidateChainNoCycle(r.Context(), s.deps.Store, id, req.OnSuccessScriptID, req.OnFailureScriptID); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.GitRepoURL != "" {
		if err := gitsync.ValidateRepoURL(req.GitRepoURL); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.GitBranch == "" {
			req.GitBranch = "main"
		}
		if err := gitsync.ValidateBranch(req.GitBranch); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.InputsSchemaJSON == "" {
		req.InputsSchemaJSON = "[]"
	}
	if !json.Valid([]byte(req.InputsSchemaJSON)) {
		writeError(w, http.StatusBadRequest, "inputs_schema_json must be valid JSON")
		return
	}
	if req.RetryBackoffSec <= 0 {
		req.RetryBackoffSec = 30
	}
	if req.TriggerType == "" {
		req.TriggerType = "manual"
	}
	if req.Timezone == "" {
		req.Timezone = "UTC"
	}

	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	req.LogDelivery = normalizeLogDelivery(req.LogDelivery)

	_, err = s.deps.Store.Write().ExecContext(r.Context(), `
UPDATE scripts SET
	trigger_type = ?, cron_expr = ?, timezone = ?,
	inputs_schema_json = ?, on_success_script_id = ?, on_failure_script_id = ?,
	max_retries = ?, retry_backoff_sec = ?, anomaly_threshold_sec = ?,
	git_repo_url = ?, git_branch = ?, git_secret_id = ?,
	timeout_seconds = ?, log_delivery = ?, next_run_at = NULL, updated_at = ?
WHERE id = ?`,
		req.TriggerType, req.CronExpr, req.Timezone,
		req.InputsSchemaJSON, req.OnSuccessScriptID, req.OnFailureScriptID,
		req.MaxRetries, req.RetryBackoffSec, req.AnomalyThresholdSec,
		req.GitRepoURL, req.GitBranch, req.GitSecretID,
		req.TimeoutSeconds, req.LogDelivery, time.Now().UTC().Unix(), id,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Requirements != nil && s.deps.Files != nil {
		var scriptName string
		if err := s.deps.Store.Read().QueryRowContext(r.Context(), `SELECT name FROM scripts WHERE id = ?`, id).Scan(&scriptName); err == nil && scriptName != "" {
			reqRel := path.Join("scripts", scriptName, "requirements.txt")
			trimmed := strings.TrimSpace(*req.Requirements)
			if trimmed == "" {
				_ = s.deps.Files.Delete(reqRel)
			} else {
				_, _ = s.deps.Files.WriteStream(reqRel, strings.NewReader(trimmed+"\n"))
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func (s *Server) handleSyncScriptGit(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid script id")
		return
	}

	var folderPath, repoURL, branch string
	var secretID sql.NullInt64
	err = s.deps.Store.Read().QueryRowContext(r.Context(), `
SELECT folder_path, git_repo_url, git_branch, git_secret_id FROM scripts WHERE id = ?`, id,
	).Scan(&folderPath, &repoURL, &branch, &secretID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "script not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if repoURL == "" {
		writeError(w, http.StatusBadRequest, "git_repo_url is not configured for this script")
		return
	}

	var pat string
	if secretID.Valid && len(s.deps.MasterKey) == secrets.MasterKeySize {
		var raw []byte
		var isSec int
		if err := s.deps.Store.Read().QueryRowContext(r.Context(),
			`SELECT value_enc, is_secret FROM secrets_vars WHERE id = ?`, secretID.Int64,
		).Scan(&raw, &isSec); err == nil {
			if isSec == 1 {
				if plain, decErr := secrets.DecryptAESGCM(s.deps.MasterKey, raw); decErr == nil {
					pat = string(plain)
				}
			} else {
				pat = string(raw)
			}
		}
	}

	if err := gitsync.SyncRepo(r.Context(), gitsync.SyncOptions{
		RepoURL: repoURL,
		Branch:  branch,
		DestDir: folderPath,
		Token:   pat,
	}); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	now := time.Now().UTC().Unix()
	_, _ = s.deps.Store.Write().ExecContext(r.Context(),
		`UPDATE scripts SET last_synced_at = ?, updated_at = ? WHERE id = ?`, now, now, id)
	writeJSON(w, http.StatusOK, map[string]any{"synced": true, "last_synced_at": now})
}

func (s *Server) handleExecutionStream(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid execution id")
		return
	}

	var status, logPath, progMsg string
	var progPct int
	err = s.deps.Store.Read().QueryRowContext(r.Context(), `
SELECT status, log_file_path, progress_pct, progress_msg FROM executions WHERE id = ?`, id,
	).Scan(&status, &logPath, &progPct, &progMsg)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "execution not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	sendEvent := func(ev runner.StreamEvent) {
		b, _ := json.Marshal(ev)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}

	// Send initial 64 KB disk tail + current progress immediately.
	if logPath != "" {
		if tail, err := runner.ReadLogTail(logPath, runner.DefaultSSETailBytes); err == nil && tail != "" {
			for _, line := range strings.Split(tail, "\n") {
				if line != "" {
					sendEvent(runner.StreamEvent{Type: "log", Line: line})
				}
			}
		}
	}
	if progPct > 0 || progMsg != "" {
		sendEvent(runner.StreamEvent{Type: "progress", Percent: progPct, Message: progMsg})
	}

	if status != "queued" && status != "running" {
		sendEvent(runner.StreamEvent{Type: "done", Status: status})
		return
	}

	ch, unsub := s.deps.Pool.Broker().Subscribe(id)
	defer unsub()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		case ev := <-ch:
			sendEvent(ev)
			if ev.Type == "done" {
				return
			}
		}
	}
}

func (s *Server) handleDebugContext(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid execution id")
		return
	}

	var scriptName, status, logPath string
	var exitCode, attempt int
	var peakRAM float64
	var startedAt, finishedAt sql.NullInt64
	err = s.deps.Store.Read().QueryRowContext(r.Context(), `
SELECT s.name, e.status, COALESCE(e.exit_code, 0), e.attempt_number, e.peak_ram_mb, e.log_file_path, e.started_at, e.finished_at
FROM executions e
JOIN scripts s ON s.id = e.script_id
WHERE e.id = ?`, id,
	).Scan(&scriptName, &status, &exitCode, &attempt, &peakRAM, &logPath, &startedAt, &finishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "execution not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	durStr := "n/a"
	if startedAt.Valid && finishedAt.Valid && finishedAt.Int64 >= startedAt.Int64 {
		durStr = fmt.Sprintf("%ds", finishedAt.Int64-startedAt.Int64)
	}

	tailLines := ""
	if logPath != "" {
		if raw, err := runner.ReadLogTail(logPath, 32*1024); err == nil {
			lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
			if len(lines) > 40 {
				lines = lines[len(lines)-40:]
			}
			tailLines = strings.Join(lines, "\n")
		}
	}

	md := fmt.Sprintf(`### Micro-Orch Debug Context (Run #%d)
- **Script:** %s
- **Status:** %s (exit code %d, attempt #%d)
- **Duration:** %s | **Peak RAM:** %.1f MB
- **Host:** %s/%s | **Micro-Orch:** %s

#### Last 40 Log Lines (Secrets Redacted)
`+"```text\n%s\n```",
		id, scriptName, status, exitCode, attempt, durStr, peakRAM,
		runtime.GOOS, runtime.GOARCH, s.deps.Version, tailLines,
	)

	writeJSON(w, http.StatusOK, map[string]any{
		"execution_id": id,
		"markdown":     md,
	})
}
