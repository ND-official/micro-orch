package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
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

// Version is overridden at build time via -ldflags="-X main.Version=v1.0.0".
var Version = "v1.0.0"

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
			_ = dispatcher.Dispatch(context.Background(), notify.Message{
				Title:      fmt.Sprintf("Run #%d", res.ExecutionID),
				ScriptName: res.ScriptName,
				Status:     res.Status,
				SummaryMD:  res.SummaryMD,
				IsError:    res.Status == "failed" || res.Status == "timeout",
			})
		},
	})
	if err != nil {
		log.Fatalf("init runner pool: %v", err)
	}
	if err := pool.Start(ctx); err != nil {
		log.Fatalf("start runner pool: %v", err)
	}
	defer pool.Close()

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
			prot := settings.Get(reqCtx, "protection_2gb", "false") == "true"
			config.ApplyLowRAMRuntimeTuning(prot)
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
