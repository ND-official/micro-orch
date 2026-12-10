package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/micro-orch/micro-orch/internal/config"
	"github.com/micro-orch/micro-orch/internal/db"
	"github.com/micro-orch/micro-orch/internal/filemanager"
	"github.com/micro-orch/micro-orch/internal/metrics"
	"github.com/micro-orch/micro-orch/internal/notify"
	"github.com/micro-orch/micro-orch/internal/runner"
	"github.com/micro-orch/micro-orch/internal/scheduler"
	"github.com/micro-orch/micro-orch/internal/secrets"
	"github.com/micro-orch/micro-orch/internal/tunnel"
	"github.com/micro-orch/micro-orch/internal/web"
)

// Version is overridden at build time via -ldflags="-X main.Version=v1.0.3".
var Version = "v1.0.3"

func main() {
	dataDir := flag.String("data-dir", defaultDataDir(), "workspace data directory")
	listenAddr := flag.String("listen", "127.0.0.1:8443", "HTTP listen address (default localhost only)")
	runInit := flag.Bool("init", false, "run interactive CLI setup wizard")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("Micro-Orch %s\n", Version)
		return
	}

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatalf("create data dir: %v", err)
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	store, err := db.Open(filepath.Join(*dataDir, "data.db"))
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer store.Close()

	if err := store.Migrate(ctx); err != nil {
		log.Fatalf("migrate database: %v", err)
	}

	masterKey, err := secrets.LoadOrGenerateMasterKey(filepath.Join(*dataDir, "master.key"))
	if err != nil {
		log.Fatalf("load master key: %v", err)
	}

	settings := config.NewSettingsStore(store)

	if *runInit || (flag.NArg() > 0 && flag.Arg(0) == "init") {
		if err := runSetupWizard(ctx, store, settings, masterKey); err != nil {
			log.Fatalf("setup wizard: %v", err)
		}
		return
	}

	protection2GB := settings.Get(ctx, "protection_2gb", "false") == "true"
	config.ApplyLowRAMRuntimeTuning(protection2GB)

	maxConcurrent, _ := strconv.Atoi(settings.Get(ctx, "max_concurrent", "2"))
	if maxConcurrent <= 0 {
		maxConcurrent = 2
	}

	vault := secrets.NewVault(store, masterKey)

	fm, err := filemanager.New(*dataDir)
	if err != nil {
		log.Fatalf("init filemanager: %v", err)
	}
	defer fm.Close()

	dispatcher := buildDispatcher(ctx, settings)

	cfURL := settings.Get(ctx, "cf_worker_url", "")
	cfSecret := settings.Get(ctx, "cf_tunnel_secret", "")
	linkMgr := tunnel.NewLinkManager(store, cfURL)
	tunnelClient := tunnel.NewClient(cfURL, cfSecret, linkMgr)
	tunnelClient.Start(ctx)
	defer tunnelClient.Stop()

	tgBackend := &telegramBotBackend{
		store:      store,
		fm:         fm,
		dispatcher: dispatcher,
	}
	tgBot := notify.NewTelegramBot(tgBackend)

	pool, err := runner.NewPool(store, vault, runner.PoolConfig{
		DataDir:       *dataDir,
		LogsDir:       filepath.Join(*dataDir, "storage", "logs"),
		TempDir:       filepath.Join(*dataDir, "temp"),
		MaxConcurrent: maxConcurrent,
		Protection2GB: protection2GB,
		ValidateOutputPath: func(relPath string) (string, error) {
			return fm.AbsPath(relPath)
		},
		OnMidRunNotify: func(execID int64, scriptName, message string) {
			if dispatcher.Count() == 0 {
				return
			}
			_ = dispatcher.Dispatch(context.Background(), notify.Message{
				Title:      fmt.Sprintf("Mid-Run Alert (Run #%d)", execID),
				ScriptName: scriptName,
				Status:     "running",
				SummaryMD:  message,
			})
		},
		OnAsk: func(runCtx context.Context, execID int64, scriptName, questionID, question string, timeout time.Duration) (string, error) {
			return tgBot.AskQuestion(runCtx, execID, scriptName, questionID, question, timeout)
		},
		OnAnomalyAlert: func(execID int64, scriptName string, elapsed, threshold time.Duration) {
			if dispatcher.Count() == 0 {
				return
			}
			_ = dispatcher.Dispatch(context.Background(), notify.Message{
				Title:      fmt.Sprintf("⚠️ Anomaly Alert (Run #%d)", execID),
				ScriptName: scriptName,
				Status:     "running",
				SummaryMD:  fmt.Sprintf("Script has been running for %s (threshold: %s).", elapsed.Round(time.Second), threshold.Round(time.Second)),
				IsError:    true,
			})
		},
		OnComplete: func(res runner.ExecutionResult) {
			if dispatcher.Count() == 0 || !res.IsFinal {
				return
			}
			msg := notify.Message{
				Title:      fmt.Sprintf("Run #%d", res.ExecutionID),
				ScriptName: res.ScriptName,
				Status:     res.Status,
				SummaryMD:  res.SummaryMD,
				IsError:    res.Status == "failed" || res.Status == "timeout",
				ErrorsOnly: res.ErrorsOnly,
			}
			delivery := res.LogDelivery
			if delivery == "" {
				delivery = "file_html"
			}
			if (delivery == "file_html" || delivery == "file_md" || delivery == "both") && res.LogFilePath != "" {
				logContent := readLogTail(res.LogFilePath, 2*1024*1024)
				safeName := strings.ReplaceAll(res.ScriptName, " ", "_")
				if delivery == "file_md" {
					msg.AttachmentName = fmt.Sprintf("%s-run-%d.md", safeName, res.ExecutionID)
					msg.AttachmentBytes = formatMarkdownLog(res.ScriptName, res.ExecutionID, res.Status, res.SummaryMD, logContent)
				} else {
					msg.AttachmentName = fmt.Sprintf("%s-run-%d.html", safeName, res.ExecutionID)
					msg.AttachmentBytes = notify.FormatDarkHTMLViewer(res.ScriptName, res.Status, res.SummaryMD, logContent)
				}
			}
			_ = dispatcher.Dispatch(context.Background(), msg)
		},
	})
	if err != nil {
		log.Fatalf("init runner pool: %v", err)
	}
	tgBackend.pool = pool
	if err := pool.Start(ctx); err != nil {
		log.Fatalf("start runner pool: %v", err)
	}
	defer pool.Close()

	configureTelegramBot(ctx, settings, tgBot)
	defer tgBot.Stop()

	sched := scheduler.New(store, pool)
	sched.Start(ctx)
	defer sched.Stop()

	col := metrics.NewCollector(store, *dataDir, pool.ActiveCount, protection2GB)
	col.Start(ctx)
	defer col.Stop()

	httpSrv, err := web.NewServer(web.Deps{
		Version:    Version,
		DataDir:    *dataDir,
		MasterKey:  masterKey,
		Store:      store,
		Settings:   settings,
		Vault:      vault,
		Pool:       pool,
		Scheduler:  sched,
		Metrics:    col,
		Files:      fm,
		Dispatcher: dispatcher,
		Tunnel:     tunnelClient,
		OnSettingsChanged: func(reqCtx context.Context) {
			dispatcher.SetDrivers(buildDrivers(reqCtx, settings)...)
			configureTelegramBot(ctx, settings, tgBot)
			prot := settings.Get(reqCtx, "protection_2gb", "false") == "true"
			config.ApplyLowRAMRuntimeTuning(prot)
		},
		OnScriptsChanged: func() {
			go tgBot.SyncCommands(ctx)
		},
		OnRestart: func() {
			log.Println("Restart requested via dashboard; exiting cleanly for systemd Restart=always...")
			stopSignals()
		},
	})
	if err != nil {
		log.Fatalf("init web server: %v", err)
	}

	server := &http.Server{
		Addr:              *listenAddr,
		Handler:           httpSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("Micro-Orch %s listening on http://%s (data-dir: %s, 2gb-mode: %v)",
			Version, *listenAddr, *dataDir, protection2GB)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("Shutting down Micro-Orch gracefully...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.Shutdown(shutCtx)
}

func configureTelegramBot(appCtx context.Context, settings *config.SettingsStore, bot *notify.TelegramBot) {
	if bot == nil {
		return
	}
	tok := settings.Get(appCtx, "telegram_token", "")
	chatID, _ := strconv.ParseInt(settings.Get(appCtx, "telegram_chat_id", "0"), 10, 64)
	bot.Configure(appCtx, tok, chatID)
}

func readLogTail(logPath string, maxBytes int64) string {
	f, err := os.Open(logPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > maxBytes {
		_, _ = f.Seek(info.Size()-maxBytes, io.SeekStart)
	}
	b, _ := io.ReadAll(io.LimitReader(f, maxBytes))
	return string(b)
}

func formatMarkdownLog(scriptName string, execID int64, status, summaryMD, logContent string) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s — Run #%d (%s)\n\n", scriptName, execID, status)
	if strings.TrimSpace(summaryMD) != "" {
		sb.WriteString("## Summary\n\n")
		sb.WriteString(strings.TrimSpace(summaryMD))
		sb.WriteString("\n\n")
	}
	sb.WriteString("## Log Output\n\n```text\n")
	sb.WriteString(logContent)
	if !strings.HasSuffix(logContent, "\n") {
		sb.WriteByte('\n')
	}
	sb.WriteString("```\n")
	return []byte(sb.String())
}

type telegramBotBackend struct {
	store      *db.DB
	pool       *runner.Pool
	fm         *filemanager.Manager
	dispatcher *notify.Dispatcher
}

func (b *telegramBotBackend) ListScripts(ctx context.Context) ([]notify.BotScriptInfo, error) {
	rows, err := b.store.Read().QueryContext(ctx, `
SELECT s.id, s.name, s.trigger_type, s.cron_expr, s.timezone, s.enabled,
       COALESCE((SELECT e.id FROM executions e WHERE e.script_id = s.id AND e.status IN ('running','queued') ORDER BY e.id DESC LIMIT 1), 0)
FROM scripts s ORDER BY s.name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []notify.BotScriptInfo
	for rows.Next() {
		var it notify.BotScriptInfo
		var en int
		if err := rows.Scan(&it.ID, &it.Name, &it.TriggerType, &it.CronExpr, &it.Timezone, &en, &it.RunningExec); err == nil {
			it.Enabled = en == 1
			it.IsRunning = it.RunningExec > 0
			out = append(out, it)
		}
	}
	return out, nil
}

func (b *telegramBotBackend) RunScript(ctx context.Context, scriptID int64) (int64, error) {
	if b.pool == nil {
		return 0, errors.New("runner pool not ready")
	}
	return b.pool.EnqueueWithOptions(ctx, runner.EnqueueOptions{
		ScriptID:      scriptID,
		TriggerSource: "telegram",
	})
}

func (b *telegramBotBackend) StopExecution(ctx context.Context, execID int64) error {
	if b.pool == nil {
		return errors.New("runner pool not ready")
	}
	return b.pool.StopExecution(ctx, execID)
}

func (b *telegramBotBackend) ListActiveExecutions(ctx context.Context) ([]notify.BotRunningExec, error) {
	rows, err := b.store.Read().QueryContext(ctx, `
SELECT e.id, s.name, e.status, e.progress_pct, COALESCE(e.started_at, 0)
FROM executions e
JOIN scripts s ON s.id = e.script_id
WHERE e.status IN ('running', 'queued')
ORDER BY e.id DESC LIMIT 20`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []notify.BotRunningExec
	for rows.Next() {
		var it notify.BotRunningExec
		if err := rows.Scan(&it.ExecID, &it.ScriptName, &it.Status, &it.Progress, &it.StartedAt); err == nil {
			out = append(out, it)
		}
	}
	return out, nil
}

func (b *telegramBotBackend) UpdateSchedule(ctx context.Context, scriptID int64, triggerType, cronExpr string, enabled bool) error {
	en := 0
	if enabled {
		en = 1
	}
	_, err := b.store.Write().ExecContext(ctx, `
UPDATE scripts
SET trigger_type = ?, cron_expr = ?, enabled = ?, next_run_at = NULL, updated_at = ?
WHERE id = ?`,
		triggerType, cronExpr, en, time.Now().UTC().Unix(), scriptID,
	)
	return err
}

func (b *telegramBotBackend) ValidateCron(expr string) error {
	_, err := scheduler.ParseCron(expr)
	return err
}

func (b *telegramBotBackend) BuildAlarmCron(hour, minute int, days []time.Weekday) (string, error) {
	return scheduler.BuildAlarmCron(hour, minute, days)
}

func (b *telegramBotBackend) ListStorageFiles(relSubdir string) ([]notify.BotFileEntry, error) {
	target := "storage"
	if relSubdir != "" {
		target = path.Join("storage", relSubdir)
	}
	entries, err := b.fm.List(target)
	if err != nil {
		return nil, err
	}
	out := make([]notify.BotFileEntry, 0, len(entries))
	for _, e := range entries {
		rel := strings.TrimPrefix(e.RelPath, "storage/")
		out = append(out, notify.BotFileEntry{
			Name:    e.Name,
			RelPath: rel,
			IsDir:   e.IsDir,
			Size:    e.Size,
		})
	}
	return out, nil
}

func (b *telegramBotBackend) OpenStorageFile(relPath string) (string, int64, io.ReadCloser, error) {
	target := path.Join("storage", relPath)
	return b.fm.OpenFileRead(target)
}

func (b *telegramBotBackend) ClearDriverHistory(ctx context.Context) int {
	if b.dispatcher == nil {
		return 0
	}
	return b.dispatcher.ClearTelegramHistory(ctx)
}

func buildDrivers(ctx context.Context, settings *config.SettingsStore) []notify.Driver {
	var drivers []notify.Driver
	if tok := settings.Get(ctx, "telegram_token", ""); tok != "" {
		chatID, _ := strconv.ParseInt(settings.Get(ctx, "telegram_chat_id", "0"), 10, 64)
		if chatID != 0 {
			drivers = append(drivers, &notify.TelegramDriver{BotToken: tok, AuthorizedChatID: chatID})
		}
	}
	if wh := settings.Get(ctx, "discord_webhook", ""); wh != "" {
		drivers = append(drivers, &notify.DiscordDriver{WebhookURL: wh})
	}
	if wh := settings.Get(ctx, "slack_webhook", ""); wh != "" {
		drivers = append(drivers, &notify.SlackDriver{WebhookURL: wh})
	}
	if topic := settings.Get(ctx, "ntfy_topic_url", ""); topic != "" {
		drivers = append(drivers, &notify.NtfyDriver{TopicURL: topic})
	}
	return drivers
}

func buildDispatcher(ctx context.Context, settings *config.SettingsStore) *notify.Dispatcher {
	return notify.NewDispatcher(buildDrivers(ctx, settings)...)
}

func defaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "./micro-orch-data"
	}
	return filepath.Join(home, "micro-orch-data")
}
