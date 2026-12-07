package tunnel

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

type fetchLogRequest struct {
	Type   string `json:"type"`
	ReqID  string `json:"req_id"`
	Token  string `json:"token"`
	Offset int64  `json:"offset"`
	Limit  int64  `json:"limit"`
}

// Client manages an on-demand outbound WebSocket connection to the user's
// Cloudflare Worker Durable Object. When active temp_links == 0, the connection
// stays closed (0 MB overhead). When active links > 0 (including right after a
// server restart), it connects automatically and serves chunked read-only logs.
type Client struct {
	workerWSURL   string
	authSecret    string
	links         *LinkManager
	checkInterval time.Duration
	pingInterval  time.Duration

	connected atomic.Bool
	wakeCh    chan struct{}

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewClient creates an on-demand WebSocket tunnel client.
// workerURL may be an https:// or wss:// URL; it is normalized to wss://<host>/agent/ws.
func NewClient(workerURL, authSecret string, links *LinkManager) *Client {
	return &Client{
		workerWSURL:   normalizeAgentWSURL(workerURL),
		authSecret:    authSecret,
		links:         links,
		checkInterval: 30 * time.Second,
		pingInterval:  45 * time.Second,
		wakeCh:        make(chan struct{}, 1),
	}
}

// Start launches the on-demand supervisor loop. On startup it checks SQLite for
// unexpired temp_links so links survive server restarts seamlessly.
func (c *Client) Start(ctx context.Context) {
	if c.workerWSURL == "" || c.links == nil {
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	c.cancel = cancel

	c.wg.Add(1)
	go c.superviseLoop(runCtx)
	c.NotifyLinksChanged()
}

// Stop disconnects the tunnel and waits for cleanup.
func (c *Client) Stop() {
	if c.cancel != nil {
		c.cancel()
	}
	c.wg.Wait()
}

// NotifyLinksChanged wakes the supervisor immediately when a new link is created or pruned.
func (c *Client) NotifyLinksChanged() {
	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
}

// IsConnected reports whether the outbound tunnel WebSocket is currently connected.
func (c *Client) IsConnected() bool {
	return c.connected.Load()
}

func (c *Client) superviseLoop(ctx context.Context) {
	defer c.wg.Done()

	backoff := 1 * time.Second
	ticker := time.NewTicker(c.checkInterval)
	defer ticker.Stop()

	for {
		active, err := c.links.PruneExpired(ctx)
		if err == nil && active > 0 {
			if err := c.runSession(ctx); err == nil {
				backoff = 1 * time.Second
				continue
			}
			// Reconnect with exponential backoff if still needed.
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 30*time.Second {
					backoff *= 2
				}
			case <-c.wakeCh:
			}
			continue
		}

		// Zero active links -> stay disconnected (0 MB RAM).
		backoff = 1 * time.Second
		select {
		case <-ctx.Done():
			return
		case <-c.wakeCh:
		case <-ticker.C:
		}
	}
}

func (c *Client) runSession(parentCtx context.Context) error {
	dialCtx, dialCancel := context.WithTimeout(parentCtx, 10*time.Second)
	defer dialCancel()

	opts := &websocket.DialOptions{
		HTTPHeader: http.Header{},
	}
	if c.authSecret != "" {
		opts.HTTPHeader.Set("Authorization", "Bearer "+c.authSecret)
	}

	conn, _, err := websocket.Dial(dialCtx, c.workerWSURL, opts)
	if err != nil {
		return err
	}
	defer func() {
		c.connected.Store(false)
		_ = conn.CloseNow()
	}()

	conn.SetReadLimit(1024 * 1024)
	c.connected.Store(true)

	sessCtx, sessCancel := context.WithCancel(parentCtx)
	defer sessCancel()

	// Background goroutine: sends Cloudflare Hibernation auto-response "ping"
	// and disconnects immediately as soon as active links drop to 0.
	go func() {
		pingTicker := time.NewTicker(c.pingInterval)
		pruneTicker := time.NewTicker(c.checkInterval)
		defer pingTicker.Stop()
		defer pruneTicker.Stop()

		for {
			select {
			case <-sessCtx.Done():
				return
			case <-pingTicker.C:
				wCtx, cancel := context.WithTimeout(sessCtx, 5*time.Second)
				_ = conn.Write(wCtx, websocket.MessageText, []byte("ping"))
				cancel()
			case <-pruneTicker.C:
				if active, err := c.links.PruneExpired(sessCtx); err == nil && active == 0 {
					sessCancel()
					_ = conn.CloseNow()
					return
				}
			case <-c.wakeCh:
				if active, err := c.links.PruneExpired(sessCtx); err == nil && active == 0 {
					sessCancel()
					_ = conn.CloseNow()
					return
				}
			}
		}
	}()

	for {
		msgType, data, err := conn.Read(sessCtx)
		if err != nil {
			if sessCtx.Err() != nil {
				return nil
			}
			return err
		}
		if msgType != websocket.MessageText {
			continue
		}
		if string(data) == "pong" {
			continue
		}

		var req fetchLogRequest
		if err := json.Unmarshal(data, &req); err != nil || req.Type != "fetch_log" {
			continue
		}

		resp, _ := c.links.ResolveAndReadChunk(sessCtx, req.ReqID, req.Token, req.Offset, req.Limit)
		payload, err := json.Marshal(resp)
		if err != nil {
			continue
		}

		writeCtx, cancel := context.WithTimeout(sessCtx, 10*time.Second)
		writeErr := conn.Write(writeCtx, websocket.MessageText, payload)
		cancel()
		if writeErr != nil {
			return writeErr
		}
	}
}

func normalizeAgentWSURL(raw string) string {
	raw = strings.TrimSpace(strings.TrimRight(raw, "/"))
	if raw == "" {
		return ""
	}
	switch {
	case strings.HasPrefix(raw, "https://"):
		raw = "wss://" + strings.TrimPrefix(raw, "https://")
	case strings.HasPrefix(raw, "http://"):
		raw = "ws://" + strings.TrimPrefix(raw, "http://")
	}
	if !strings.HasSuffix(raw, "/agent/ws") {
		raw += "/agent/ws"
	}
	return raw
}
