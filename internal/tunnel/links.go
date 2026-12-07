package tunnel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/micro-orch/micro-orch/internal/db"
)

const (
	DefaultChunkLimit int64 = 256 * 1024 // 256 KB safe chunk size
	MaxChunkLimit     int64 = 512 * 1024 // 512 KB hard cap per WS message
)

var (
	ErrLinkNotFoundOrExpired = errors.New("tunnel: temporary link not found or expired")
)

// LogChunkResponse is returned over the WebSocket tunnel for a temporary log link request.
type LogChunkResponse struct {
	Type       string `json:"type"`
	ReqID      string `json:"req_id"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	ScriptName string `json:"script_name,omitempty"`
	Status     string `json:"status,omitempty"`
	SummaryMD  string `json:"summary_md,omitempty"`
	Content    string `json:"content,omitempty"`
	Offset     int64  `json:"offset"`
	TotalBytes int64  `json:"total_bytes"`
	HasMore    bool   `json:"has_more"`
}

// LinkManager persists SHA-256 hashes of temporary log tokens in SQLite and serves
// chunked, read-only log slices directly from disk.
type LinkManager struct {
	store         *db.DB
	workerBaseURL string
	nowFunc       func() time.Time
}

// NewLinkManager constructs a LinkManager backed by store.
func NewLinkManager(store *db.DB, workerBaseURL string) *LinkManager {
	return &LinkManager{
		store:         store,
		workerBaseURL: strings.TrimRight(strings.TrimSpace(workerBaseURL), "/"),
		nowFunc:       time.Now,
	}
}

// CreateLink generates a 64-character hex random token, stores ONLY its SHA-256 hash
// in temp_links, and returns the raw token and full shareable HTTPS URL.
func (lm *LinkManager) CreateLink(ctx context.Context, executionID int64, ttlHours int) (rawToken, fullURL string, expiresAt time.Time, err error) {
	if ttlHours <= 0 {
		ttlHours = 10
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", time.Time{}, fmt.Errorf("tunnel: generate token: %w", err)
	}
	rawToken = hex.EncodeToString(raw)
	tokenHash := hashTokenHex(rawToken)

	now := lm.nowFunc().UTC()
	expiresAt = now.Add(time.Duration(ttlHours) * time.Hour)

	_, err = lm.store.Write().ExecContext(ctx, `
INSERT INTO temp_links (token_hash, execution_id, expires_at, created_at)
VALUES (?, ?, ?, ?)`,
		tokenHash, executionID, expiresAt.Unix(), now.Unix(),
	)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("tunnel: insert temp link: %w", err)
	}

	if lm.workerBaseURL != "" {
		fullURL = lm.workerBaseURL + "/logs/" + rawToken
	}
	return rawToken, fullURL, expiresAt, nil
}

// PruneExpired deletes expired links from SQLite and returns the count of still-active links.
// Called on startup for Server Restart Auto-Recovery and periodically to manage on-demand WS state.
func (lm *LinkManager) PruneExpired(ctx context.Context) (int, error) {
	nowUnix := lm.nowFunc().UTC().Unix()
	if _, err := lm.store.Write().ExecContext(ctx,
		`DELETE FROM temp_links WHERE expires_at <= ?`, nowUnix,
	); err != nil {
		return 0, fmt.Errorf("tunnel: prune expired links: %w", err)
	}

	var active int
	if err := lm.store.Read().QueryRowContext(ctx,
		`SELECT COUNT(1) FROM temp_links WHERE expires_at > ?`, nowUnix,
	).Scan(&active); err != nil {
		return 0, fmt.Errorf("tunnel: count active links: %w", err)
	}
	return active, nil
}

// ResolveAndReadChunk validates rawToken (via SHA-256 hash + expiry) and reads a bounded
// chunk from the execution's on-disk log file without loading the entire file into RAM.
// Passing offset < 0 reads the tail (last `limit` bytes) of the log.
func (lm *LinkManager) ResolveAndReadChunk(ctx context.Context, reqID, rawToken string, offset, limit int64) (LogChunkResponse, error) {
	resp := LogChunkResponse{
		Type:  "log_chunk",
		ReqID: reqID,
	}

	if len(rawToken) != 64 {
		resp.Error = "invalid token"
		return resp, ErrLinkNotFoundOrExpired
	}

	if limit <= 0 {
		limit = DefaultChunkLimit
	}
	if limit > MaxChunkLimit {
		limit = MaxChunkLimit
	}

	nowUnix := lm.nowFunc().UTC().Unix()
	tokenHash := hashTokenHex(rawToken)

	var scriptName, status, summaryMD, logPath string
	err := lm.store.Read().QueryRowContext(ctx, `
SELECT s.name, e.status, e.summary_md, e.log_file_path
FROM temp_links t
JOIN executions e ON e.id = t.execution_id
JOIN scripts s ON s.id = e.script_id
WHERE t.token_hash = ? AND t.expires_at > ?`,
		tokenHash, nowUnix,
	).Scan(&scriptName, &status, &summaryMD, &logPath)
	if errors.Is(err, sql.ErrNoRows) {
		resp.Error = "link not found or expired"
		return resp, ErrLinkNotFoundOrExpired
	}
	if err != nil {
		resp.Error = "internal error"
		return resp, fmt.Errorf("tunnel: resolve token: %w", err)
	}

	content, actualOffset, totalBytes, err := readFileChunk(logPath, offset, limit)
	if err != nil {
		resp.Error = "log file unavailable"
		return resp, err
	}

	resp.OK = true
	resp.ScriptName = scriptName
	resp.Status = status
	resp.SummaryMD = summaryMD
	resp.Content = content
	resp.Offset = actualOffset
	resp.TotalBytes = totalBytes
	resp.HasMore = actualOffset > 0
	return resp, nil
}

func readFileChunk(logPath string, offset, limit int64) (content string, actualOffset, totalBytes int64, err error) {
	f, err := os.Open(logPath)
	if err != nil {
		return "", 0, 0, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", 0, 0, err
	}
	totalBytes = info.Size()

	if offset < 0 {
		// Tail view: read last `limit` bytes.
		actualOffset = totalBytes - limit
		if actualOffset < 0 {
			actualOffset = 0
		}
	} else {
		actualOffset = offset
		if actualOffset > totalBytes {
			actualOffset = totalBytes
		}
	}

	if _, err := f.Seek(actualOffset, io.SeekStart); err != nil {
		return "", 0, totalBytes, err
	}

	buf := make([]byte, limit)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", actualOffset, totalBytes, err
	}
	return string(buf[:n]), actualOffset, totalBytes, nil
}

func hashTokenHex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
