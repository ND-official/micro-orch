package tunnel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/micro-orch/micro-orch/internal/db"
)

func TestOnDemandTunnelLifecycleAndChunkedLogFetch(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	store, err := db.Open(filepath.Join(dir, "tunnel.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	// Create sample script + execution + on-disk log file.
	logPath := filepath.Join(dir, "1.log")
	logText := strings.Repeat("log line hello world\n", 100)
	if err := os.WriteFile(logPath, []byte(logText), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	nowUnix := time.Now().UTC().Unix()
	res, _ := store.Write().ExecContext(ctx, `
INSERT INTO scripts (name, folder_path, created_at, updated_at) VALUES ('yt-dl', ?, ?, ?)`, dir, nowUnix, nowUnix)
	scriptID, _ := res.LastInsertId()
	res, _ = store.Write().ExecContext(ctx, `
INSERT INTO executions (script_id, trigger_source, status, summary_md, log_file_path, created_at)
VALUES (?, 'web', 'success', 'All done', ?, ?)`, scriptID, logPath, nowUnix)
	execID, _ := res.LastInsertId()

	// Mock Cloudflare Durable Object WebSocket endpoint.
	gotAuth := make(chan string, 1)
	wsConnCh := make(chan *websocket.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case gotAuth <- r.Header.Get("Authorization"):
		default:
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		wsConnCh <- c
		<-r.Context().Done()
	}))
	defer srv.Close()

	var fakeNowUnix atomic.Int64
	fakeNowUnix.Store(time.Now().UTC().Unix())

	lm := NewLinkManager(store, srv.URL)
	lm.nowFunc = func() time.Time { return time.Unix(fakeNowUnix.Load(), 0).UTC() }

	client := NewClient(srv.URL, "super-tunnel-secret", lm)
	client.checkInterval = 100 * time.Millisecond
	client.pingInterval = 5 * time.Second
	client.Start(ctx)
	defer client.Stop()

	// 1. With 0 active links, tunnel must stay disconnected.
	time.Sleep(120 * time.Millisecond)
	if client.IsConnected() {
		t.Fatal("expected tunnel to remain disconnected when active links == 0")
	}

	// 2. Create a temp link -> verify only SHA-256 hash is stored in DB, never raw token.
	rawToken, fullURL, _, err := lm.CreateLink(ctx, execID, 10)
	if err != nil {
		t.Fatalf("CreateLink: %v", err)
	}
	if !strings.HasSuffix(fullURL, "/logs/"+rawToken) {
		t.Fatalf("unexpected fullURL: %s", fullURL)
	}
	var storedHash string
	_ = store.Read().QueryRowContext(ctx, `SELECT token_hash FROM temp_links LIMIT 1`).Scan(&storedHash)
	if storedHash == rawToken || len(storedHash) != 64 {
		t.Fatalf("expected SHA-256 hash in DB, got %q", storedHash)
	}

	// 3. Notify client -> should connect automatically with Bearer secret.
	client.NotifyLinksChanged()

	var serverConn *websocket.Conn
	select {
	case serverConn = <-wsConnCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for on-demand tunnel connection")
	}
	defer serverConn.CloseNow()

	if authHdr := <-gotAuth; authHdr != "Bearer super-tunnel-secret" {
		t.Fatalf("unexpected Authorization header: %q", authHdr)
	}

	// 4. Simulate Durable Object requesting a 200-byte tail chunk over WebSocket.
	reqBytes, _ := json.Marshal(fetchLogRequest{
		Type:   "fetch_log",
		ReqID:  "req-1",
		Token:  rawToken,
		Offset: -1,
		Limit:  200,
	})
	if err := serverConn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
		t.Fatalf("server write fetch_log: %v", err)
	}

	_, respBytes, err := serverConn.Read(ctx)
	if err != nil {
		t.Fatalf("server read log_chunk: %v", err)
	}
	var chunk LogChunkResponse
	if err := json.Unmarshal(respBytes, &chunk); err != nil {
		t.Fatalf("unmarshal log_chunk: %v", err)
	}
	if !chunk.OK || chunk.ScriptName != "yt-dl" || len(chunk.Content) != 200 || !chunk.HasMore {
		t.Fatalf("unexpected chunk response: %+v", chunk)
	}

	// 5. Advance clock past 10h expiry -> client should auto-disconnect.
	fakeNowUnix.Add(int64((11 * time.Hour).Seconds()))
	client.NotifyLinksChanged()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && client.IsConnected() {
		time.Sleep(30 * time.Millisecond)
	}
	if client.IsConnected() {
		t.Fatal("expected tunnel to auto-disconnect after all temp links expired")
	}
}
