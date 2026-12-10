package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/micro-orch/micro-orch/internal/auth"
	"github.com/micro-orch/micro-orch/internal/config"
	"github.com/micro-orch/micro-orch/internal/db"
)

func runSetupWizard(ctx context.Context, store *db.DB, settings *config.SettingsStore, _ []byte) error {
	in := bufio.NewReader(os.Stdin)

	fmt.Println("==========================================")
	fmt.Println("   Micro-Orch — Quick Setup Wizard        ")
	fmt.Println("==========================================")

	// 1. Hardware Auto-Detection & 2 GB RAM Protection Mode
	hw := config.DetectHardware()
	fmt.Printf("\n[Hardware] Detected %d CPU core(s), %d MB RAM\n", hw.CPUCores, hw.TotalRAMMB)
	protection2GB := hw.Needs2GBProtection
	if hw.Needs2GBProtection {
		ans := promptLine(in, "RAM <= 2 GB detected. Enable 2 GB RAM Protection Mode? [Y/n]: ", "Y")
		protection2GB = !strings.HasPrefix(strings.ToLower(ans), "n")
	}
	if protection2GB {
		if err := settings.Set(ctx, "protection_2gb", "true"); err != nil {
			return fmt.Errorf("save protection_2gb: %w", err)
		}
		if err := settings.Set(ctx, "max_concurrent", "1"); err != nil {
			return fmt.Errorf("save max_concurrent: %w", err)
		}
	} else {
		if err := settings.Set(ctx, "protection_2gb", "false"); err != nil {
			return fmt.Errorf("save protection_2gb: %w", err)
		}
		if err := settings.Set(ctx, "max_concurrent", "2"); err != nil {
			return fmt.Errorf("save max_concurrent: %w", err)
		}
	}

	if settings.Get(ctx, "timezone", "") == "" {
		if err := settings.Set(ctx, "timezone", "UTC"); err != nil {
			return fmt.Errorf("save default timezone: %w", err)
		}
	}

	// 2. Admin Account Creation (2FA QR, Timezone & Bots are configured in the Web UI Settings tab)
	fmt.Println("\n--- Admin Account Setup ---")
	username := promptLine(in, "Admin Username [admin]: ", "admin")
	password := promptLine(in, "Master Password (min 10 chars): ", "")
	for len(password) < 10 {
		fmt.Println("Password must be at least 10 characters.")
		password = promptLine(in, "Master Password: ", "")
	}

	passHash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}

	_, err = store.Write().ExecContext(ctx, `
INSERT INTO users (username, password_hash, totp_secret_enc, recovery_codes_hash, created_at)
VALUES (?, ?, NULL, '[]', ?)
ON CONFLICT(username) DO UPDATE SET
	password_hash = excluded.password_hash`,
		username, passHash, time.Now().UTC().Unix(),
	)
	if err != nil {
		return fmt.Errorf("save admin user: %w", err)
	}

	fmt.Println("\nSetup complete! Open the Web Dashboard to finish configuring Timezone, 2FA QR Code, and Telegram notifications:")
	fmt.Println("  Local Dashboard : http://127.0.0.1:8443")
	fmt.Println("  SSH Tunnel      : ssh -L 8443:127.0.0.1:8443 user@your-server-ip")
	return nil
}

func promptLine(r *bufio.Reader, label, def string) string {
	fmt.Print(label)
	line, _ := r.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}
