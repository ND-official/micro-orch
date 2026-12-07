package runner

import (
	"errors"
	"io"
	"os"
	"sync"
)

const DefaultSSETailBytes int64 = 64 * 1024 // 64 KB initial tail for late-joining viewers

// StreamEvent is pushed over SSE to live browser viewers.
type StreamEvent struct {
	Type    string `json:"type"` // "log", "progress", "done"
	Line    string `json:"line,omitempty"`
	Percent int    `json:"percent,omitempty"`
	Message string `json:"message,omitempty"`
	Status  string `json:"status,omitempty"`
}

// LogBroker is a zero-idle-RAM in-memory Pub/Sub fan-out for live execution SSE streams.
type LogBroker struct {
	mu   sync.RWMutex
	subs map[int64]map[chan StreamEvent]struct{}
}

func NewLogBroker() *LogBroker {
	return &LogBroker{
		subs: make(map[int64]map[chan StreamEvent]struct{}),
	}
}

// Subscribe attaches a buffered channel for execID and returns a cleanup function.
func (b *LogBroker) Subscribe(execID int64) (<-chan StreamEvent, func()) {
	ch := make(chan StreamEvent, 64)
	b.mu.Lock()
	if b.subs[execID] == nil {
		b.subs[execID] = make(map[chan StreamEvent]struct{})
	}
	b.subs[execID][ch] = struct{}{}
	b.mu.Unlock()

	unsub := func() {
		b.mu.Lock()
		if m, ok := b.subs[execID]; ok {
			delete(m, ch)
			if len(m) == 0 {
				delete(b.subs, execID)
			}
		}
		b.mu.Unlock()
	}
	return ch, unsub
}

// Publish sends an event to all active subscribers for execID without ever blocking the runner.
func (b *LogBroker) Publish(execID int64, ev StreamEvent) {
	if b == nil {
		return
	}
	b.mu.RLock()
	m := b.subs[execID]
	if len(m) == 0 {
		b.mu.RUnlock()
		return
	}
	for ch := range m {
		select {
		case ch <- ev:
		default:
			// Drop frame for slow browser clients so Python stdout never stalls.
		}
	}
	b.mu.RUnlock()
}

// ReadLogTail reads at most the last maxBytes (default 64 KB) from an on-disk log file.
func ReadLogTail(logPath string, maxBytes int64) (string, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultSSETailBytes
	}
	f, err := os.Open(logPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := info.Size()
	start := size - maxBytes
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return "", err
	}
	buf := make([]byte, size-start)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", err
	}
	return string(buf[:n]), nil
}
