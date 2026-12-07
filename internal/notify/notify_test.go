package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTelegramWhitelistAttachmentsAndClear(t *testing.T) {
	var msgCalls, docCalls, delCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			msgCalls.Add(1)
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":101}}`))
		case strings.HasSuffix(r.URL.Path, "/sendDocument"):
			docCalls.Add(1)
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":102}}`))
		case strings.HasSuffix(r.URL.Path, "/deleteMessage"):
			delCalls.Add(1)
			_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tg := &TelegramDriver{
		BotToken:         "123:TEST",
		AuthorizedChatID: 999888,
		APIBaseURL:       srv.URL,
	}

	// Whitelist check
	if !tg.IsAuthorized(999888) {
		t.Fatal("expected authorized user to pass whitelist")
	}
	if tg.IsAuthorized(111222) {
		t.Fatal("expected unauthorized user to be rejected")
	}

	disp := NewDispatcher(tg)
	ctx := context.Background()

	// 1. ErrorsOnly=true + IsError=false -> attachment stripped -> sendMessage only.
	err := disp.Dispatch(ctx, Message{
		Title:           "Run #1",
		ScriptName:      "yt-dl",
		Status:          "success",
		SummaryMD:       "All good",
		AttachmentName:  "log.html",
		AttachmentBytes: []byte("<html>ok</html>"),
		IsError:         false,
		ErrorsOnly:      true,
	})
	if err != nil {
		t.Fatalf("Dispatch(success/errors_only) error = %v", err)
	}
	if msgCalls.Load() != 1 || docCalls.Load() != 0 {
		t.Fatalf("expected sendMessage=1 sendDocument=0, got %d/%d", msgCalls.Load(), docCalls.Load())
	}

	// 2. ErrorsOnly=true + IsError=true -> attachment sent -> sendDocument.
	err = disp.Dispatch(ctx, Message{
		Title:           "Run #2",
		ScriptName:      "yt-dl",
		Status:          "failed",
		SummaryMD:       "Crash",
		AttachmentName:  "log.html",
		AttachmentBytes: FormatDarkHTMLViewer("yt-dl", "failed", "Crash", "<script>alert(1)</script>"),
		IsError:         true,
		ErrorsOnly:      true,
	})
	if err != nil {
		t.Fatalf("Dispatch(error) error = %v", err)
	}
	if docCalls.Load() != 1 {
		t.Fatalf("expected sendDocument=1, got %d", docCalls.Load())
	}

	// 3. /clear deletes both tracked messages.
	deleted := tg.ClearChatHistory(ctx)
	if deleted != 2 || delCalls.Load() != 2 {
		t.Fatalf("expected 2 deleted messages on /clear, got deleted=%d calls=%d", deleted, delCalls.Load())
	}
}

func TestDiscordSlackNtfyAndHTMLXSSGuard(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	disp := NewDispatcher(
		&DiscordDriver{WebhookURL: srv.URL},
		&SlackDriver{WebhookURL: srv.URL},
		&NtfyDriver{TopicURL: srv.URL, Token: "tk_test"},
	)

	if err := disp.Dispatch(context.Background(), Message{
		Title:       "Alert",
		ScriptName:  "api-check",
		Status:      "success",
		TempLinkURL: "https://example.workers.dev/logs/abc",
	}); err != nil {
		t.Fatalf("Dispatch() error = %v", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("expected 3 driver calls, got %d", hits.Load())
	}

	// Verify XSS escaping in Dark-Mode HTML log attachment.
	htmlDoc := string(FormatDarkHTMLViewer("test", "failed", "", `<script>alert("xss")</script>`))
	if strings.Contains(htmlDoc, `<script>alert`) {
		t.Fatal("unescaped <script> tag found in Dark-Mode HTML viewer")
	}
}
