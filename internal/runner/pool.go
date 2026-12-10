package runner

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/micro-orch/micro-orch/internal/db"
	"github.com/micro-orch/micro-orch/internal/secrets"
)

const (
	stopReasonNone int32 = iota
	stopReasonManual
	stopReasonTimeout
)

var (
	ErrScriptNotFound    = errors.New("runner: script not found")
	ErrExecutionNotFound = errors.New("runner: execution not found")
)

// ExecutionResult is passed to optional completion hooks (notifications, temp links, etc.).
type ExecutionResult struct {
	ExecutionID   int64
	ScriptID      int64
	ScriptName    string
	Status        string
	ExitCode      int
	SummaryMD     string
	LogFilePath   string
	PeakRAMMB     float64
	Duration      time.Duration
	AttemptNumber int
	MaxRetries    int
	IsFinal       bool
	OutputFiles   []string
	LogDelivery   string
	ErrorsOnly    bool
}

// EnqueueOptions specifies full parameters for queuing an execution (inputs, retries, chaining).
type EnqueueOptions struct {
	ScriptID      int64
	TriggerSource string
	Payload       string
	Inputs        map[string]string
	AttemptNumber int
	ChainDepth    int
	ScheduledAt   time.Time
	ParentExecID  int64
	ParentStatus  string
	ParentOutputs []string
}

type queuedMeta struct {
	payload       string
	parentExecID  int64
	parentStatus  string
	parentOutputs []string
}

type activeRun struct {
	cancel     context.CancelFunc
	stopReason atomic.Int32
}

// PoolConfig configures the execution worker pool.
type PoolConfig struct {
	DataDir            string
	LogsDir            string
	TempDir            string
	MaxConcurrent      int
	Protection2GB      bool
	GracePeriod        time.Duration
	Broker             *LogBroker
	ValidateOutputPath func(rawPath string) (string, error)
	OnMidRunNotify     func(execID int64, scriptName, message string)
	OnAsk              func(ctx context.Context, execID int64, scriptName, questionID, question string, timeout time.Duration) (string, error)
	OnAnomalyAlert     func(execID int64, scriptName string, elapsed, threshold time.Duration)
	OnComplete         func(ExecutionResult)
}

// Pool manages queued and running Python script executions with bounded concurrency.
type Pool struct {
	store              *db.DB
	vault              *secrets.Vault
	envMgr             *EnvManager
	cgroupMode         CgroupMode
	dataDir            string
	sdkDir             string
	logsDir            string
	tempDir            string
	maxConcurrent      int
	protection2GB      bool
	gracePeriod        time.Duration
	broker             *LogBroker
	validateOutputPath func(string) (string, error)
	onMidRunNotify     func(int64, string, string)
	onAsk              func(context.Context, int64, string, string, string, time.Duration) (string, error)
	onAnomalyAlert     func(int64, string, time.Duration, time.Duration)
	onComplete         func(ExecutionResult)

	wakeCh chan struct{}

	mu      sync.Mutex
	active  map[int64]*activeRun
	metas   map[int64]queuedMeta
	activeN atomic.Int32

	cancelPool context.CancelFunc
	wg         sync.WaitGroup
}

// NewPool creates a worker pool backed by SQLite for persistent queuing.
func NewPool(store *db.DB, vault *secrets.Vault, cfg PoolConfig) (*Pool, error) {
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 2
	}
	if cfg.GracePeriod <= 0 {
		cfg.GracePeriod = defaultGracePeriod
	}
	if err := os.MkdirAll(cfg.LogsDir, 0o700); err != nil {
		return nil, fmt.Errorf("runner: create logs dir: %w", err)
	}
	if err := os.MkdirAll(cfg.TempDir, 0o700); err != nil {
		return nil, fmt.Errorf("runner: create temp dir: %w", err)
	}

	dataDir := cfg.DataDir
	if dataDir == "" {
		dataDir = filepath.Dir(cfg.TempDir)
	}
	sdkDir, err := EnsureSDK(dataDir)
	if err != nil {
		return nil, err
	}

	broker := cfg.Broker
	if broker == nil {
		broker = NewLogBroker()
	}

	return &Pool{
		store:              store,
		vault:              vault,
		envMgr:             NewEnvManager(),
		cgroupMode:         DetectCgroupMode(),
		dataDir:            dataDir,
		sdkDir:             sdkDir,
		logsDir:            cfg.LogsDir,
		tempDir:            cfg.TempDir,
		maxConcurrent:      cfg.MaxConcurrent,
		protection2GB:      cfg.Protection2GB,
		gracePeriod:        cfg.GracePeriod,
		broker:             broker,
		validateOutputPath: cfg.ValidateOutputPath,
		onMidRunNotify:     cfg.OnMidRunNotify,
		onAsk:              cfg.OnAsk,
		onAnomalyAlert:     cfg.OnAnomalyAlert,
		onComplete:         cfg.OnComplete,
		wakeCh:             make(chan struct{}, 1),
		active:             make(map[int64]*activeRun),
		metas:              make(map[int64]queuedMeta),
	}, nil
}

// Broker returns the SSE LogBroker associated with this pool.
func (p *Pool) Broker() *LogBroker {
	return p.broker
}

// Start recovers any interrupted runs from a prior crash and spawns worker goroutines.
func (p *Pool) Start(ctx context.Context) error {
	if err := p.recoverInterrupted(ctx); err != nil {
		return err
	}

	poolCtx, cancel := context.WithCancel(ctx)
	p.cancelPool = cancel

	for i := 0; i < p.maxConcurrent; i++ {
		p.wg.Add(1)
		go p.workerLoop(poolCtx)
	}

	p.signalWake()
	return nil
}

// Close gracefully stops all workers and waits for active scripts to exit.
func (p *Pool) Close() {
	if p.cancelPool != nil {
		p.cancelPool()
	}
	p.wg.Wait()
}

// ActiveCount returns the number of scripts currently executing.
func (p *Pool) ActiveCount() int {
	return int(p.activeN.Load())
}

// Enqueue persists a standard queued execution in SQLite and wakes a worker.
func (p *Pool) Enqueue(ctx context.Context, scriptID int64, triggerSource, payload string) (int64, error) {
	return p.EnqueueWithOptions(ctx, EnqueueOptions{
		ScriptID:      scriptID,
		TriggerSource: triggerSource,
		Payload:       payload,
	})
}

// EnqueueWithOptions persists a queued execution supporting dynamic inputs, delayed retries, and chaining.
func (p *Pool) EnqueueWithOptions(ctx context.Context, opts EnqueueOptions) (int64, error) {
	var exists int
	if err := p.store.Read().QueryRowContext(ctx,
		`SELECT COUNT(1) FROM scripts WHERE id = ?`, opts.ScriptID,
	).Scan(&exists); err != nil {
		return 0, fmt.Errorf("runner: verify script %d: %w", opts.ScriptID, err)
	}
	if exists == 0 {
		return 0, ErrScriptNotFound
	}

	if _, err := ValidateAndBuildInputEnv(opts.Inputs); err != nil {
		return 0, err
	}

	inputsJSON := "{}"
	if len(opts.Inputs) > 0 {
		b, _ := json.Marshal(opts.Inputs)
		inputsJSON = string(b)
	}
	attempt := opts.AttemptNumber
	if attempt <= 0 {
		attempt = 1
	}
	schedUnix := int64(0)
	if !opts.ScheduledAt.IsZero() {
		schedUnix = opts.ScheduledAt.UTC().Unix()
	}
	triggerSrc := opts.TriggerSource
	if triggerSrc == "" {
		triggerSrc = "web"
	}

	now := time.Now().UTC().Unix()
	res, err := p.store.Write().ExecContext(ctx, `
INSERT INTO executions (
	script_id, trigger_source, status, inputs_used_json,
	attempt_number, chain_depth, scheduled_at, created_at
) VALUES (?, ?, 'queued', ?, ?, ?, ?, ?)`,
		opts.ScriptID, triggerSrc, inputsJSON, attempt, opts.ChainDepth, schedUnix, now,
	)
	if err != nil {
		return 0, fmt.Errorf("runner: enqueue execution: %w", err)
	}

	execID, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("runner: last insert id: %w", err)
	}

	if opts.Payload != "" || opts.ParentExecID > 0 {
		p.mu.Lock()
		p.metas[execID] = queuedMeta{
			payload:       opts.Payload,
			parentExecID:  opts.ParentExecID,
			parentStatus:  opts.ParentStatus,
			parentOutputs: opts.ParentOutputs,
		}
		p.mu.Unlock()
	}

	p.signalWake()
	return execID, nil
}

// StopExecution stops a queued or running execution cleanly.
func (p *Pool) StopExecution(ctx context.Context, execID int64) error {
	p.mu.Lock()
	run, isRunning := p.active[execID]
	p.mu.Unlock()

	if isRunning {
		run.stopReason.Store(stopReasonManual)
		run.cancel()
		return nil
	}

	now := time.Now().UTC().Unix()
	res, err := p.store.Write().ExecContext(ctx, `
UPDATE executions
SET status = 'stopped', finished_at = ?
WHERE id = ? AND status = 'queued'`,
		now, execID,
	)
	if err != nil {
		return fmt.Errorf("runner: stop queued execution %d: %w", execID, err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		p.mu.Lock()
		delete(p.metas, execID)
		p.mu.Unlock()
		return nil
	}

	var exists int
	if err := p.store.Read().QueryRowContext(ctx, `SELECT COUNT(1) FROM executions WHERE id = ?`, execID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrExecutionNotFound
	}
	return nil
}

func (p *Pool) recoverInterrupted(ctx context.Context) error {
	now := time.Now().UTC().Unix()
	_, err := p.store.Write().ExecContext(ctx, `
UPDATE executions
SET status = 'failed',
    summary_md = CASE WHEN summary_md = '' THEN 'Execution interrupted by server restart.' ELSE summary_md END,
    finished_at = ?
WHERE status = 'running'`,
		now,
	)
	if err != nil {
		return fmt.Errorf("runner: recover interrupted executions: %w", err)
	}
	return nil
}

func (p *Pool) signalWake() {
	select {
	case p.wakeCh <- struct{}{}:
	default:
	}
}

func (p *Pool) workerLoop(ctx context.Context) {
	defer p.wg.Done()

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		job, ok, err := p.claimNextQueued(ctx)
		if err == nil && ok {
			p.executeJob(ctx, job)
			continue
		}

		select {
		case <-ctx.Done():
			return
		case <-p.wakeCh:
		case <-ticker.C:
		}
	}
}

type claimedJob struct {
	execID              int64
	scriptID            int64
	scriptName          string
	folderPath          string
	entryFile           string
	triggerType         string
	triggerSource       string
	timeoutSeconds      int
	memoryLimitMB       int
	maxRetries          int
	retryBackoffSec     int
	anomalyThresholdSec int
	onSuccessScriptID   sql.NullInt64
	onFailureScriptID   sql.NullInt64
	inputsUsedJSON      string
	attemptNumber       int
	chainDepth          int
	logDelivery         string
	errorsOnly          bool
}

// claimNextQueued atomically transitions the oldest due queued execution to running.
func (p *Pool) claimNextQueued(ctx context.Context) (claimedJob, bool, error) {
	tx, err := p.store.Write().BeginTx(ctx, nil)
	if err != nil {
		return claimedJob{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	nowUnix := time.Now().UTC().Unix()
	var job claimedJob
	var errorsOnlyInt int
	err = tx.QueryRowContext(ctx, `
SELECT
	e.id, s.id, s.name, s.folder_path, s.entry_file, s.trigger_type, e.trigger_source,
	s.timeout_seconds, s.memory_limit_mb, s.max_retries, s.retry_backoff_sec,
	s.anomaly_threshold_sec, s.on_success_script_id, s.on_failure_script_id,
	e.inputs_used_json, e.attempt_number, e.chain_depth,
	s.log_delivery, s.errors_only
FROM executions e
JOIN scripts s ON s.id = e.script_id
WHERE e.status = 'queued' AND e.scheduled_at <= ?
ORDER BY e.id ASC
LIMIT 1`, nowUnix,
	).Scan(
		&job.execID, &job.scriptID, &job.scriptName, &job.folderPath, &job.entryFile,
		&job.triggerType, &job.triggerSource, &job.timeoutSeconds, &job.memoryLimitMB,
		&job.maxRetries, &job.retryBackoffSec, &job.anomalyThresholdSec,
		&job.onSuccessScriptID, &job.onFailureScriptID,
		&job.inputsUsedJSON, &job.attemptNumber, &job.chainDepth,
		&job.logDelivery, &errorsOnlyInt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return claimedJob{}, false, nil
	}
	if err != nil {
		return claimedJob{}, false, err
	}
	job.errorsOnly = errorsOnlyInt == 1

	logPath := filepath.Join(p.logsDir, fmt.Sprintf("%d.log", job.execID))
	if _, err := tx.ExecContext(ctx, `
UPDATE executions
SET status = 'running', log_file_path = ?, started_at = ?
WHERE id = ?`,
		logPath, nowUnix, job.execID,
	); err != nil {
		return claimedJob{}, false, err
	}

	if err := tx.Commit(); err != nil {
		return claimedJob{}, false, err
	}
	return job, true, nil
}

func (p *Pool) executeJob(poolCtx context.Context, job claimedJob) {
	p.activeN.Add(1)
	defer p.activeN.Add(-1)

	started := time.Now()
	logPath := filepath.Join(p.logsDir, fmt.Sprintf("%d.log", job.execID))
	summaryPath := filepath.Join(p.tempDir, fmt.Sprintf("summary-%d.md", job.execID))
	defer os.Remove(summaryPath)
	askDir := filepath.Join(p.tempDir, fmt.Sprintf("ask-%d", job.execID))
	_ = os.MkdirAll(askDir, 0o700)
	defer os.RemoveAll(askDir)

	p.mu.Lock()
	meta := p.metas[job.execID]
	delete(p.metas, job.execID)
	p.mu.Unlock()

	runCtx, cancel := context.WithCancel(poolCtx)
	run := &activeRun{cancel: cancel}

	p.mu.Lock()
	p.active[job.execID] = run
	p.mu.Unlock()

	defer func() {
		cancel()
		p.mu.Lock()
		delete(p.active, job.execID)
		p.mu.Unlock()
	}()

	var timeoutTimer *time.Timer
	if job.timeoutSeconds > 0 {
		timeoutTimer = time.AfterFunc(time.Duration(job.timeoutSeconds)*time.Second, func() {
			if run.stopReason.CompareAndSwap(stopReasonNone, stopReasonTimeout) {
				cancel()
			}
		})
		defer timeoutTimer.Stop()
	}

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		p.finalizeExecution(job, "failed", -1, fmt.Sprintf("Failed to open log file: %v", err), logPath, 0, time.Since(started), nil)
		return
	}
	defer logFile.Close()

	var envMap map[string]string
	var secretVals []string
	if p.vault != nil {
		envMap, secretVals, err = p.vault.ResolveForScript(runCtx, job.scriptID)
		if err != nil {
			_, _ = fmt.Fprintf(logFile, "[micro-orch] vault resolution failed: %v\n", err)
			p.finalizeExecution(job, "failed", -1, fmt.Sprintf("Vault resolution failed: %v", err), logPath, 0, time.Since(started), nil)
			return
		}
	}

	redactor := NewRedactingWriter(logFile, secretVals)

	// Track registered outputs & mid-run alerts safely.
	var outputsMu sync.Mutex
	var outputFiles []string
	notifyLimiter := NewMidRunNotifyLimiter(MaxMidRunNotifyPerMin)

	redactor.SetOnLine(func(redactedLine string) {
		if ev, ok := ParseOrchEvent(redactedLine); ok {
			switch ev.Type {
			case "progress":
				_, _ = p.store.Write().ExecContext(context.Background(),
					`UPDATE executions SET progress_pct = ?, progress_msg = ? WHERE id = ?`,
					ev.Percent, ev.Message, job.execID,
				)
				p.broker.Publish(job.execID, StreamEvent{
					Type:    "progress",
					Percent: ev.Percent,
					Message: ev.Message,
				})
			case "notify":
				if p.onMidRunNotify != nil && ev.Message != "" && notifyLimiter.Allow() {
					go p.onMidRunNotify(job.execID, job.scriptName, ev.Message)
				}
			case "ask":
				if p.onAsk != nil && ev.ID != "" && ev.Message != "" {
					safeID := sanitizeAskID(ev.ID)
					if safeID != "" {
						tmo := time.Duration(ev.Timeout) * time.Second
						if tmo < 10*time.Second {
							tmo = 5 * time.Minute
						}
						if tmo > 30*time.Minute {
							tmo = 30 * time.Minute
						}
						go func(qid, qmsg string, timeout time.Duration) {
							ans, err := p.onAsk(runCtx, job.execID, job.scriptName, qid, qmsg, timeout)
							if err != nil {
								return
							}
							tmp := filepath.Join(askDir, qid+".tmp")
							dst := filepath.Join(askDir, qid+".ans")
							if os.WriteFile(tmp, []byte(ans), 0o600) == nil {
								_ = os.Rename(tmp, dst)
							}
						}(safeID, ev.Message, tmo)
					}
				}
			case "output":
				if ev.File != "" {
					validPath := ev.File
					if p.validateOutputPath != nil {
						checked, err := p.validateOutputPath(ev.File)
						if err != nil {
							return // reject workspace-escaping output path
						}
						validPath = checked
					}
					outputsMu.Lock()
					outputFiles = append(outputFiles, validPath)
					outputsMu.Unlock()
				}
			}
			return
		}
		p.broker.Publish(job.execID, StreamEvent{
			Type: "log",
			Line: redactedLine,
		})
	})

	bin, args, err := p.envMgr.PrepareCommand(runCtx, job.folderPath, job.entryFile, redactor)
	if err != nil {
		_, _ = fmt.Fprintf(redactor, "[micro-orch] environment setup failed: %v\n", err)
		_ = redactor.Flush()
		p.finalizeExecution(job, "failed", -1, BuildExecutionSummary(summaryPath, "failed", -1, time.Since(started), 0, redactor.LastLines(), secretVals), logPath, 0, time.Since(started), nil)
		return
	}

	finalBin, finalArgs := WrapWithCgroup(p.cgroupMode, CgroupConfig{
		MemoryLimitMB: job.memoryLimitMB,
		Protection2GB: p.protection2GB,
	}, bin, args)

	cmd := exec.Command(finalBin, finalArgs...)
	cmd.Dir = job.folderPath
	cmd.Stdout = redactor
	cmd.Stderr = redactor
	configureProcessGroup(cmd)

	// Build PYTHONPATH including embedded _sdk so `import orch` works with zero pip install.
	pyPath := p.sdkDir
	if existing := os.Getenv("PYTHONPATH"); existing != "" {
		pyPath = pyPath + string(os.PathListSeparator) + existing
	}

	childEnv := append(os.Environ(),
		"PYTHONUNBUFFERED=1",
		"PYTHONPATH="+pyPath,
		"ORCH_SUMMARY_FILE="+summaryPath,
		"ORCH_ASK_DIR="+askDir,
		fmt.Sprintf("ORCH_EXECUTION_ID=%d", job.execID),
		fmt.Sprintf("ORCH_SCRIPT_ID=%d", job.scriptID),
	)
	if meta.payload != "" {
		childEnv = append(childEnv, "ORCH_PAYLOAD="+meta.payload)
	}
	if meta.parentExecID > 0 {
		childEnv = append(childEnv,
			fmt.Sprintf("ORCH_PARENT_EXEC_ID=%d", meta.parentExecID),
			"ORCH_PARENT_STATUS="+meta.parentStatus,
			"ORCH_PARENT_OUTPUTS="+strings.Join(meta.parentOutputs, ","),
		)
	}
	if job.inputsUsedJSON != "" && job.inputsUsedJSON != "{}" {
		var inputs map[string]string
		if json.Unmarshal([]byte(job.inputsUsedJSON), &inputs) == nil {
			if inputEnv, err := ValidateAndBuildInputEnv(inputs); err == nil {
				childEnv = append(childEnv, inputEnv...)
			}
		}
	}
	for k, v := range envMap {
		childEnv = append(childEnv, k+"="+v)
	}
	cmd.Env = childEnv

	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(redactor, "[micro-orch] failed to start process: %v\n", err)
		_ = redactor.Flush()
		p.finalizeExecution(job, "failed", -1, BuildExecutionSummary(summaryPath, "failed", -1, time.Since(started), 0, redactor.LastLines(), secretVals), logPath, 0, time.Since(started), nil)
		return
	}

	pgid := cmd.Process.Pid
	waitDone := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(waitDone)
	}()

	var anomalyThreshold time.Duration
	if job.triggerType != "24x7" && p.onAnomalyAlert != nil {
		anomalyThreshold = ComputeAnomalyThreshold(runCtx, p.store, job.scriptID, job.anomalyThresholdSec)
	}
	anomalyFired := false

	var peakRAM float64
	sampleTicker := time.NewTicker(250 * time.Millisecond)
	defer sampleTicker.Stop()

	done := false
	for !done {
		select {
		case <-waitDone:
			done = true
		case <-runCtx.Done():
			gracefulStopGroup(pgid, waitDone, p.gracePeriod)
			done = true
		case <-sampleTicker.C:
			if rss := sampleProcessTreeRSSMB(pgid); rss > peakRAM {
				peakRAM = rss
			}
			if !anomalyFired && anomalyThreshold > 0 && time.Since(started) > anomalyThreshold {
				anomalyFired = true
				go p.onAnomalyAlert(job.execID, job.scriptName, time.Since(started), anomalyThreshold)
			}
		}
	}

	_ = redactor.Flush()
	dur := time.Since(started)

	status := "success"
	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
		status = "failed"
	}

	switch run.stopReason.Load() {
	case stopReasonManual:
		status = "stopped"
	case stopReasonTimeout:
		status = "timeout"
	}

	outputsMu.Lock()
	finalOutputs := append([]string(nil), outputFiles...)
	outputsMu.Unlock()

	summary := BuildExecutionSummary(summaryPath, status, exitCode, dur, peakRAM, redactor.LastLines(), secretVals)
	p.finalizeExecution(job, status, exitCode, summary, logPath, peakRAM, dur, finalOutputs)
}

func (p *Pool) finalizeExecution(job claimedJob, status string, exitCode int, summaryMD, logPath string, peakRAMMB float64, dur time.Duration, outputFiles []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	outputsJSON := "[]"
	if len(outputFiles) > 0 {
		b, _ := json.Marshal(outputFiles)
		outputsJSON = string(b)
	}

	now := time.Now().UTC().Unix()
	_, _ = p.store.Write().ExecContext(ctx, `
UPDATE executions
SET status = ?, exit_code = ?, summary_md = ?, peak_ram_mb = ?, output_files_json = ?, finished_at = ?
WHERE id = ?`,
		status, exitCode, summaryMD, peakRAMMB, outputsJSON, now, job.execID,
	)

	p.broker.Publish(job.execID, StreamEvent{
		Type:   "done",
		Status: status,
	})

	// 1. Auto-Retry with Exponential Backoff (never retry manual stops).
	willRetry := (status == "failed" || status == "timeout") && job.attemptNumber <= job.maxRetries
	if willRetry {
		delay := ComputeRetryDelay(job.retryBackoffSec, job.attemptNumber)
		var prevInputs map[string]string
		_ = json.Unmarshal([]byte(job.inputsUsedJSON), &prevInputs)
		_, _ = p.EnqueueWithOptions(ctx, EnqueueOptions{
			ScriptID:      job.scriptID,
			TriggerSource: job.triggerSource,
			Inputs:        prevInputs,
			AttemptNumber: job.attemptNumber + 1,
			ChainDepth:    job.chainDepth,
			ScheduledAt:   time.Now().UTC().Add(delay),
		})
	} else {
		// 2. Final outcome -> Trigger Chained Script (bounded by MaxChainDepth).
		if job.chainDepth < MaxChainDepth {
			var nextScriptID int64
			if status == "success" && job.onSuccessScriptID.Valid {
				nextScriptID = job.onSuccessScriptID.Int64
			} else if (status == "failed" || status == "timeout") && job.onFailureScriptID.Valid {
				nextScriptID = job.onFailureScriptID.Int64
			}
			if nextScriptID > 0 {
				_, _ = p.EnqueueWithOptions(ctx, EnqueueOptions{
					ScriptID:      nextScriptID,
					TriggerSource: job.triggerSource,
					ChainDepth:    job.chainDepth + 1,
					ParentExecID:  job.execID,
					ParentStatus:  status,
					ParentOutputs: outputFiles,
				})
			}
		}
	}

	if p.onComplete != nil {
		p.onComplete(ExecutionResult{
			ExecutionID:   job.execID,
			ScriptID:      job.scriptID,
			ScriptName:    job.scriptName,
			Status:        status,
			ExitCode:      exitCode,
			SummaryMD:     summaryMD,
			LogFilePath:   logPath,
			PeakRAMMB:     peakRAMMB,
			Duration:      dur,
			AttemptNumber: job.attemptNumber,
			MaxRetries:    job.maxRetries,
			IsFinal:       !willRetry,
			OutputFiles:   outputFiles,
			LogDelivery:   job.logDelivery,
			ErrorsOnly:    job.errorsOnly,
		})
	}
}

func sanitizeAskID(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
		if b.Len() >= 24 {
			break
		}
	}
	return b.String()
}
