package notify

import (
	"context"
	"errors"
	"fmt"
	"html"
	"strings"
	"sync"
)

// Message represents a normalized execution or system alert dispatched to notification drivers.
type Message struct {
	Title           string
	ScriptName      string
	Status          string
	SummaryMD       string
	TempLinkURL     string
	AttachmentName  string
	AttachmentBytes []byte
	IsError         bool
	ErrorsOnly      bool
}

// Driver sends notifications to a specific chat or push platform.
type Driver interface {
	Name() string
	Send(ctx context.Context, msg Message) error
}

// Dispatcher fans out messages to all configured notification drivers while
// enforcing the Blueprint Anti-Spam & Storage Guard (ErrorsOnly).
type Dispatcher struct {
	mu      sync.RWMutex
	drivers []Driver
}

// NewDispatcher creates a Dispatcher with the provided active drivers.
func NewDispatcher(drivers ...Driver) *Dispatcher {
	d := &Dispatcher{}
	d.SetDrivers(drivers...)
	return d
}

// SetDrivers hot-reloads the active notification drivers safely at runtime.
func (d *Dispatcher) SetDrivers(drivers ...Driver) {
	active := make([]Driver, 0, len(drivers))
	for _, drv := range drivers {
		if drv != nil {
			active = append(active, drv)
		}
	}
	d.mu.Lock()
	d.drivers = active
	d.mu.Unlock()
}

// ClearTelegramHistory deletes tracked bot messages on any configured TelegramDriver.
func (d *Dispatcher) ClearTelegramHistory(ctx context.Context) int {
	d.mu.RLock()
	drivers := append([]Driver(nil), d.drivers...)
	d.mu.RUnlock()
	total := 0
	for _, drv := range drivers {
		if tg, ok := drv.(*TelegramDriver); ok {
			total += tg.ClearChatHistory(ctx)
		}
	}
	return total
}

// Count returns how many notification drivers are enabled.
func (d *Dispatcher) Count() int {
	d.mu.RLock()
	n := len(d.drivers)
	d.mu.RUnlock()
	return n
}

// Dispatch delivers msg to every enabled driver. When msg.ErrorsOnly is true
// and !msg.IsError, heavy file attachments and temp links are stripped so only
// a compact status summary is sent (anti-spam & storage guard).
func (d *Dispatcher) Dispatch(ctx context.Context, msg Message) error {
	d.mu.RLock()
	drivers := append([]Driver(nil), d.drivers...)
	d.mu.RUnlock()

	if len(drivers) == 0 {
		return nil
	}

	effective := msg
	if effective.ErrorsOnly && !effective.IsError {
		effective.AttachmentName = ""
		effective.AttachmentBytes = nil
		effective.TempLinkURL = ""
	}

	var errs []error
	for _, drv := range drivers {
		if err := drv.Send(ctx, effective); err != nil {
			errs = append(errs, fmt.Errorf("notify/%s: %w", drv.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// FormatPlainText formats a concise human-readable notification body.
func FormatPlainText(msg Message) string {
	var sb strings.Builder
	icon := "✅"
	if msg.IsError {
		icon = "❌"
	}
	fmt.Fprintf(&sb, "%s %s", icon, msg.Title)
	if msg.ScriptName != "" {
		fmt.Fprintf(&sb, " — %s (%s)", msg.ScriptName, msg.Status)
	}
	if strings.TrimSpace(msg.SummaryMD) != "" {
		sb.WriteString("\n\n")
		sb.WriteString(strings.TrimSpace(msg.SummaryMD))
	}
	if msg.TempLinkURL != "" {
		fmt.Fprintf(&sb, "\n\nView Log: %s", msg.TempLinkURL)
	}
	return sb.String()
}

// FormatDarkHTMLViewer generates a self-contained, XSS-safe Dark-Mode HTML log file
// suitable for attachment via Telegram/Discord/Slack.
func FormatDarkHTMLViewer(scriptName, status, summaryMD, logContent string) []byte {
	var sb strings.Builder
	sb.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8">`)
	sb.WriteString(`<meta name="viewport" content="width=device-width,initial-scale=1">`)
	sb.WriteString(`<title>Micro-Orch Log — ` + html.EscapeString(scriptName) + `</title>`)
	sb.WriteString(`<style>body{margin:0;padding:24px;background:#0d1117;color:#e6edf3;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;line-height:1.5}header{border-bottom:1px solid #30363d;padding-bottom:12px;margin-bottom:16px}h1{margin:0;font-size:1.1rem}.badge{display:inline-block;padding:2px 8px;border-radius:12px;background:#21262d;font-size:.85rem;margin-left:8px}pre{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;overflow-x:auto;white-space:pre-wrap;word-break:break-word}</style>`)
	sb.WriteString(`</head><body><header><h1>` + html.EscapeString(scriptName))
	sb.WriteString(`<span class="badge">` + html.EscapeString(status) + `</span></h1></header>`)
	if strings.TrimSpace(summaryMD) != "" {
		sb.WriteString(`<section><h2>Summary</h2><pre>` + html.EscapeString(summaryMD) + `</pre></section>`)
	}
	sb.WriteString(`<section><h2>Log Output</h2><pre>` + html.EscapeString(logContent) + `</pre></section></body></html>`)
	return []byte(sb.String())
}
