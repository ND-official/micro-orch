package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/micro-orch/micro-orch/internal/auth"
	"github.com/micro-orch/micro-orch/internal/config"
	"github.com/micro-orch/micro-orch/internal/db"
	"github.com/micro-orch/micro-orch/internal/secrets"
)

func runSetupWizard(ctx context.Context, store *db.DB, settings *config.SettingsStore, masterKey []byte) error {
	in := bufio.NewReader(os.Stdin)

	fmt.Println("==========================================")
	fmt.Println("   Micro-Orch — Interactive Setup Wizard  ")
	fmt.Println("==========================================")

	// 1. Hardware Auto-Detection
	hw := config.DetectHardware()
	fmt.Printf("\n[Hardware] Detected %d CPU core(s), %d MB RAM\n", hw.CPUCores, hw.TotalRAMMB)
	protection2GB := hw.Needs2GBProtection
	if hw.Needs2GBProtection {
		ans := promptLine(in, "RAM <= 2 GB detected. Enable 2 GB RAM Protection Mode? [Y/n]: ", "Y")
		protection2GB = !strings.HasPrefix(strings.ToLower(ans), "n")
	}
	if protection2GB {
		_ = settings.Set(ctx, "protection_2gb", "true")
		_ = settings.Set(ctx, "max_concurrent", "1")
	} else {
		_ = settings.Set(ctx, "protection_2gb", "false")
		_ = settings.Set(ctx, "max_concurrent", "2")
	}

	// 2. Server Identity & Timezone
	name := promptLine(in, "Server / Instance Name [micro-orch-server]: ", "micro-orch-server")
	tz := promptLine(in, "Timezone (e.g. UTC, Asia/Colombo) [UTC]: ", "UTC")
	_ = settings.Set(ctx, "instance_name", name)
	_ = settings.Set(ctx, "timezone", tz)

	// 3. Optional Notification Bot
	fmt.Println("\nNotification Service: [1] Telegram  [2] Discord  [3] Slack  [4] ntfy.sh  [5] Skip")
	botChoice := promptLine(in, "Select option [5]: ", "5")
	switch botChoice {
	case "1":
		tok := promptLine(in, "Telegram Bot Token: ", "")
		chatID := promptLine(in, "Authorized Telegram User ID: ", "")
		if tok != "" && chatID != "" {
			_ = settings.Set(ctx, "telegram_token", tok)
			_ = settings.Set(ctx, "telegram_chat_id", chatID)
		}
	case "2":
		wh := promptLine(in, "Discord Webhook URL: ", "")
		if wh != "" {
			_ = settings.Set(ctx, "discord_webhook", wh)
		}
	case "3":
		wh := promptLine(in, "Slack Webhook URL: ", "")
		if wh != "" {
			_ = settings.Set(ctx, "slack_webhook", wh)
		}
	case "4":
		topic := promptLine(in, "ntfy Topic URL: ", "")
		if topic != "" {
			_ = settings.Set(ctx, "ntfy_topic_url", topic)
		}
	}

	// 4. Default Log Delivery Method
	fmt.Println("\nDefault Log Receiving Method: [1] File (.md)  [2] File (.html)  [3] Temporary Link (Cloudflare)  [4] Both  [5] None")
	logChoice := promptLine(in, "Select option [1]: ", "1")
	logMode := "file_md"
	switch logChoice {
	case "2":
		logMode = "file_html"
	case "3":
		logMode = "link"
	case "4":
		logMode = "both"
	case "5":
		logMode = "none"
	}
	_ = settings.Set(ctx, "default_log_delivery", logMode)

	if logMode == "link" || logMode == "both" {
		cfURL := promptLine(in, "Cloudflare Worker URL (e.g. https://micro-orch-log-tunnel.yourname.workers.dev): ", "")
		if cfURL != "" {
			rawSec := make([]byte, 24)
			_, _ = rand.Read(rawSec)
			tunnelSec := hex.EncodeToString(rawSec)
			_ = settings.Set(ctx, "cf_worker_url", cfURL)
			_ = settings.Set(ctx, "cf_tunnel_secret", tunnelSec)
			fmt.Printf("Generated TUNNEL_SECRET (set via `wrangler secret put TUNNEL_SECRET` or Cloudflare Dashboard): %s\n", tunnelSec)
		}
	}

	// 5. Admin Account + TOTP 2FA + 5 Recovery Codes
	fmt.Println("\n--- Admin Account & 2FA Setup ---")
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

	totpSecret, err := auth.GenerateTOTPSecret()
	if err != nil {
		return err
	}
	totpEnc, err := secrets.EncryptAESGCM(masterKey, []byte(totpSecret))
	if err != nil {
		return err
	}
	plainCodes, codeHashes, err := auth.GenerateRecoveryCodes(5)
	if err != nil {
		return err
	}
	hashesJSON, _ := json.Marshal(codeHashes)

	_, err = store.Write().ExecContext(ctx, `
INSERT INTO users (username, password_hash, totp_secret_enc, recovery_codes_hash, created_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(username) DO UPDATE SET
	password_hash = excluded.password_hash,
	totp_secret_enc = excluded.totp_secret_enc,
	recovery_codes_hash = excluded.recovery_codes_hash`,
		username, passHash, totpEnc, string(hashesJSON), time.Now().UTC().Unix(),
	)
	if err != nil {
		return fmt.Errorf("save admin user: %w", err)
	}

	fmt.Println("\n=== 2-Step Verification (TOTP) ===")
	fmt.Printf("Secret Key : %s\n", totpSecret)
	fmt.Printf("OTPAuth URI: %s\n", auth.BuildOTPAuthURI("Micro-Orch", username, totpSecret))
	fmt.Println("\n=== Save These 5 Single-Use Recovery Codes Safely ===")
	for i, c := range plainCodes {
		fmt.Printf("  %d. %s\n", i+1, c)
	}

	fmt.Println("\nSetup complete! Start Micro-Orch and access locally at:")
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
