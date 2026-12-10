package runner

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed sdk_orch.py
var embeddedOrchSDK []byte

const (
	OrchEventPrefix       = "::ORCH_EVT::"
	MaxMidRunNotifyPerMin = 5
)

// OrchEvent represents a structured protocol event emitted by Python `import orch`.
type OrchEvent struct {
	Type    string `json:"t"` // "progress", "notify", "output", "ask"
	ID      string `json:"id"`
	Percent int    `json:"p"`
	Message string `json:"m"`
	File    string `json:"f"`
	Timeout int    `json:"timeout"`
}

// EnsureSDK writes the embedded orch.py helper into <dataDir>/_sdk/orch.py so every
// Python script can `import orch` via PYTHONPATH without pip install.
func EnsureSDK(dataDir string) (string, error) {
	sdkDir := filepath.Join(dataDir, "_sdk")
	if err := os.MkdirAll(sdkDir, 0o700); err != nil {
		return "", fmt.Errorf("runner: create _sdk dir: %w", err)
	}
	target := filepath.Join(sdkDir, "orch.py")
	if err := os.WriteFile(target, embeddedOrchSDK, 0o644); err != nil {
		return "", fmt.Errorf("runner: write orch.py sdk: %w", err)
	}
	return sdkDir, nil
}

// ParseOrchEvent extracts a structured OrchEvent from a redacted stdout line.
func ParseOrchEvent(redactedLine string) (OrchEvent, bool) {
	trimmed := strings.TrimSpace(redactedLine)
	if !strings.HasPrefix(trimmed, OrchEventPrefix) {
		return OrchEvent{}, false
	}
	rawJSON := strings.TrimPrefix(trimmed, OrchEventPrefix)
	var ev OrchEvent
	if err := json.Unmarshal([]byte(rawJSON), &ev); err != nil || ev.Type == "" {
		return OrchEvent{}, false
	}
	if ev.Percent < 0 {
		ev.Percent = 0
	}
	if ev.Percent > 100 {
		ev.Percent = 100
	}
	return ev, true
}

// MidRunNotifyLimiter enforces max 5 mid-run orch.notify() alerts per minute per execution.
type MidRunNotifyLimiter struct {
	mu      sync.Mutex
	maxPerM int
	stamps  []time.Time
	nowFunc func() time.Time
}

func NewMidRunNotifyLimiter(maxPerMin int) *MidRunNotifyLimiter {
	if maxPerMin <= 0 {
		maxPerMin = MaxMidRunNotifyPerMin
	}
	return &MidRunNotifyLimiter{
		maxPerM: maxPerMin,
		nowFunc: time.Now,
	}
}

func (l *MidRunNotifyLimiter) Allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFunc()
	cutoff := now.Add(-1 * time.Minute)
	kept := l.stamps[:0]
	for _, t := range l.stamps {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	l.stamps = kept
	if len(l.stamps) >= l.maxPerM {
		return false
	}
	l.stamps = append(l.stamps, now)
	return true
}
