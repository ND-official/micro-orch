package runner

import (
	"bytes"
	"io"
	"sort"
	"strings"
	"sync"
)

const (
	redactedPlaceholder = "[REDACTED]"
	maxTailLines        = 5
	maxTailLineBytes    = 512
)

// RedactingWriter streams bytes directly to dst (typically an *os.File) while
// masking any configured secret values with [REDACTED] — including secrets split
// across chunk boundaries — using O(maxSecretLen) memory.
// It also retains only the last 5 redacted lines for fallback summaries and
// invokes an optional post-redaction onLine hook for ::ORCH_EVT:: & SSE streaming.
type RedactingWriter struct {
	mu           sync.Mutex
	dst          io.Writer
	secrets      [][]byte
	maxSecretLen int
	pending      []byte
	onLine       func(redactedLine string)

	// Tiny ring buffer for last 5 redacted output lines.
	lineBuf   []byte
	lastLines []string
}

// NewRedactingWriter creates a streaming secret redactor wrapping dst.
func NewRedactingWriter(dst io.Writer, secretValues []string) *RedactingWriter {
	seen := make(map[string]struct{}, len(secretValues))
	cleaned := make([]string, 0, len(secretValues))
	for _, s := range secretValues {
		if len(s) < 3 {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		cleaned = append(cleaned, s)
	}

	// Sort longest-first so shorter substrings don't break longer secret matches.
	sort.Slice(cleaned, func(i, j int) bool {
		return len(cleaned[i]) > len(cleaned[j])
	})

	secretsBytes := make([][]byte, len(cleaned))
	maxLen := 0
	for i, s := range cleaned {
		secretsBytes[i] = []byte(s)
		if len(s) > maxLen {
			maxLen = len(s)
		}
	}

	return &RedactingWriter{
		dst:          dst,
		secrets:      secretsBytes,
		maxSecretLen: maxLen,
	}
}

// SetOnLine registers a callback invoked on every complete line AFTER secret redaction.
func (rw *RedactingWriter) SetOnLine(fn func(redactedLine string)) {
	rw.mu.Lock()
	rw.onLine = fn
	rw.mu.Unlock()
}

// Write redacts secrets from p (considering any carried-over tail bytes) and
// writes safe bytes directly to dst.
func (rw *RedactingWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	var emitted []string
	var hook func(string)

	rw.mu.Lock()
	hook = rw.onLine
	if rw.maxSecretLen == 0 {
		emitted = rw.captureLines(p)
		_, err := rw.dst.Write(p)
		rw.mu.Unlock()
		if err != nil {
			return 0, err
		}
		if hook != nil {
			for _, line := range emitted {
				hook(line)
			}
		}
		return len(p), nil
	}

	buf := make([]byte, 0, len(rw.pending)+len(p))
	buf = append(buf, rw.pending...)
	buf = append(buf, p...)

	buf = rw.redactBytes(buf)

	hold := rw.maxSecretLen - 1
	if len(buf) <= hold {
		rw.pending = buf
		rw.mu.Unlock()
		return len(p), nil
	}

	flush := buf[:len(buf)-hold]
	rw.pending = append([]byte(nil), buf[len(buf)-hold:]...)

	emitted = rw.captureLines(flush)
	_, err := rw.dst.Write(flush)
	rw.mu.Unlock()
	if err != nil {
		return 0, err
	}

	if hook != nil {
		for _, line := range emitted {
			hook(line)
		}
	}
	return len(p), nil
}

// Flush writes any remaining buffered tail bytes after redacting them.
func (rw *RedactingWriter) Flush() error {
	var emitted []string
	var hook func(string)

	rw.mu.Lock()
	hook = rw.onLine
	if len(rw.pending) > 0 {
		out := rw.redactBytes(rw.pending)
		rw.pending = nil
		emitted = append(emitted, rw.captureLines(out)...)
		if _, err := rw.dst.Write(out); err != nil {
			rw.mu.Unlock()
			return err
		}
	}
	if len(rw.lineBuf) > 0 {
		line := strings.TrimRight(string(rw.lineBuf), "\r")
		rw.pushLine(line)
		emitted = append(emitted, line)
		rw.lineBuf = nil
	}
	rw.mu.Unlock()

	if hook != nil {
		for _, line := range emitted {
			hook(line)
		}
	}
	return nil
}

// LastLines returns up to the last 5 redacted lines emitted by the script.
func (rw *RedactingWriter) LastLines() []string {
	rw.mu.Lock()
	defer rw.mu.Unlock()

	out := make([]string, len(rw.lastLines))
	copy(out, rw.lastLines)
	return out
}

func (rw *RedactingWriter) redactBytes(b []byte) []byte {
	placeholder := []byte(redactedPlaceholder)
	for _, sec := range rw.secrets {
		if bytes.Contains(b, sec) {
			b = bytes.ReplaceAll(b, sec, placeholder)
		}
	}
	return b
}

func (rw *RedactingWriter) captureLines(chunk []byte) []string {
	var emitted []string
	for _, b := range chunk {
		if b == '\n' {
			line := strings.TrimRight(string(rw.lineBuf), "\r")
			rw.pushLine(line)
			emitted = append(emitted, line)
			rw.lineBuf = rw.lineBuf[:0]
			continue
		}
		if len(rw.lineBuf) < maxTailLineBytes {
			rw.lineBuf = append(rw.lineBuf, b)
		}
	}
	return emitted
}

func (rw *RedactingWriter) pushLine(line string) {
	if strings.TrimSpace(line) == "" {
		return
	}
	if len(rw.lastLines) >= maxTailLines {
		rw.lastLines = append(rw.lastLines[1:], line)
	} else {
		rw.lastLines = append(rw.lastLines, line)
	}
}

// RedactString masks any secret values inside a string (used for summary files).
func RedactString(s string, secretValues []string) string {
	if s == "" || len(secretValues) == 0 {
		return s
	}
	sorted := append([]string(nil), secretValues...)
	sort.Slice(sorted, func(i, j int) bool {
		return len(sorted[i]) > len(sorted[j])
	})
	for _, sec := range sorted {
		if len(sec) >= 3 {
			s = strings.ReplaceAll(s, sec, redactedPlaceholder)
		}
	}
	return s
}
