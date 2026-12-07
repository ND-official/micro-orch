package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TelegramDriver sends alerts and file attachments via the Telegram Bot API,
// tracks sent message IDs for /clear chat cache cleanup, and enforces an
// AuthorizedUserID whitelist for incoming commands (/logs, /clear, refresh).
type TelegramDriver struct {
	BotToken         string
	AuthorizedChatID int64
	APIBaseURL       string // Optional override for testing; defaults to https://api.telegram.org
	Client           *http.Client

	mu             sync.Mutex
	sentMessageIDs []int64
}

func (t *TelegramDriver) Name() string { return "telegram" }

func (t *TelegramDriver) apiURL(method string) string {
	base := strings.TrimRight(t.APIBaseURL, "/")
	if base == "" {
		base = "https://api.telegram.org"
	}
	return fmt.Sprintf("%s/bot%s/%s", base, t.BotToken, method)
}

func (t *TelegramDriver) httpClient() *http.Client {
	if t.Client != nil {
		return t.Client
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// IsAuthorized returns true ONLY when senderID matches AuthorizedChatID.
// All other users' commands are silently dropped per Blueprint Section 6.
func (t *TelegramDriver) IsAuthorized(senderID int64) bool {
	return t.AuthorizedChatID != 0 && senderID == t.AuthorizedChatID
}

// Send dispatches a text message or multipart document attachment to Telegram.
func (t *TelegramDriver) Send(ctx context.Context, msg Message) error {
	if t.BotToken == "" || t.AuthorizedChatID == 0 {
		return fmt.Errorf("telegram bot token and authorized chat id are required")
	}

	if len(msg.AttachmentBytes) > 0 && msg.AttachmentName != "" {
		return t.sendDocument(ctx, FormatPlainText(msg), msg.AttachmentName, msg.AttachmentBytes)
	}
	return t.sendMessage(ctx, FormatPlainText(msg))
}

func (t *TelegramDriver) sendMessage(ctx context.Context, text string) error {
	payload := map[string]any{
		"chat_id": t.AuthorizedChatID,
		"text":    truncate(text, 4000),
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.apiURL("sendMessage"), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := t.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram sendMessage status %d", resp.StatusCode)
	}
	t.recordMessageID(resp.Body)
	return nil
}

func (t *TelegramDriver) sendDocument(ctx context.Context, caption, filename string, data []byte) error {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	_ = mw.WriteField("chat_id", strconv.FormatInt(t.AuthorizedChatID, 10))
	_ = mw.WriteField("caption", truncate(caption, 1000))

	fw, err := mw.CreateFormFile("document", filename)
	if err != nil {
		return err
	}
	if _, err := fw.Write(data); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.apiURL("sendDocument"), &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())

	resp, err := t.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram sendDocument status %d", resp.StatusCode)
	}
	t.recordMessageID(resp.Body)
	return nil
}

// ClearChatHistory deletes all tracked bot log messages/files via Telegram API (/clear).
func (t *TelegramDriver) ClearChatHistory(ctx context.Context) int {
	t.mu.Lock()
	ids := append([]int64(nil), t.sentMessageIDs...)
	t.sentMessageIDs = nil
	t.mu.Unlock()

	deleted := 0
	for _, msgID := range ids {
		payload, _ := json.Marshal(map[string]any{
			"chat_id":    t.AuthorizedChatID,
			"message_id": msgID,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.apiURL("deleteMessage"), bytes.NewReader(payload))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := t.httpClient().Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode < 300 {
				deleted++
			}
		}
	}
	return deleted
}

func (t *TelegramDriver) recordMessageID(r io.Reader) {
	var parsed struct {
		OK     bool `json:"ok"`
		Result struct {
			MessageID int64 `json:"message_id"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(r, 16*1024)).Decode(&parsed); err == nil && parsed.Result.MessageID > 0 {
		t.mu.Lock()
		t.sentMessageIDs = append(t.sentMessageIDs, parsed.Result.MessageID)
		if len(t.sentMessageIDs) > 200 {
			t.sentMessageIDs = t.sentMessageIDs[len(t.sentMessageIDs)-200:]
		}
		t.mu.Unlock()
	}
}

// DiscordDriver delivers notifications (with optional file attachment) to a Discord Webhook URL.
type DiscordDriver struct {
	WebhookURL string
	Client     *http.Client
}

func (d *DiscordDriver) Name() string { return "discord" }

func (d *DiscordDriver) Send(ctx context.Context, msg Message) error {
	if d.WebhookURL == "" {
		return fmt.Errorf("discord webhook url is required")
	}
	client := d.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	text := truncate(FormatPlainText(msg), 1950)
	if len(msg.AttachmentBytes) > 0 && msg.AttachmentName != "" {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		payloadJSON, _ := json.Marshal(map[string]string{"content": text})
		_ = mw.WriteField("payload_json", string(payloadJSON))
		fw, err := mw.CreateFormFile("files[0]", msg.AttachmentName)
		if err != nil {
			return err
		}
		if _, err := fw.Write(msg.AttachmentBytes); err != nil {
			return err
		}
		_ = mw.Close()

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.WebhookURL, &body)
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("discord webhook status %d", resp.StatusCode)
		}
		return nil
	}

	body, _ := json.Marshal(map[string]string{"content": text})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("discord webhook status %d", resp.StatusCode)
	}
	return nil
}

// SlackDriver delivers notifications to a Slack Incoming Webhook URL.
type SlackDriver struct {
	WebhookURL string
	Client     *http.Client
}

func (s *SlackDriver) Name() string { return "slack" }

func (s *SlackDriver) Send(ctx context.Context, msg Message) error {
	if s.WebhookURL == "" {
		return fmt.Errorf("slack webhook url is required")
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	body, _ := json.Marshal(map[string]string{
		"text": truncate(FormatPlainText(msg), 3500),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("slack webhook status %d", resp.StatusCode)
	}
	return nil
}

// NtfyDriver sends push notifications to ntfy.sh or a self-hosted ntfy server.
type NtfyDriver struct {
	TopicURL string
	Token    string
	Client   *http.Client
}

func (n *NtfyDriver) Name() string { return "ntfy" }

func (n *NtfyDriver) Send(ctx context.Context, msg Message) error {
	if n.TopicURL == "" {
		return fmt.Errorf("ntfy topic url is required")
	}
	client := n.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.TopicURL, strings.NewReader(FormatPlainText(msg)))
	if err != nil {
		return err
	}
	req.Header.Set("Title", msg.Title)
	if msg.IsError {
		req.Header.Set("Priority", "high")
		req.Header.Set("Tags", "rotating_light")
	} else {
		req.Header.Set("Priority", "default")
		req.Header.Set("Tags", "white_check_mark")
	}
	if msg.TempLinkURL != "" {
		req.Header.Set("Click", msg.TempLinkURL)
	}
	if n.Token != "" {
		req.Header.Set("Authorization", "Bearer "+n.Token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy status %d", resp.StatusCode)
	}
	return nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
