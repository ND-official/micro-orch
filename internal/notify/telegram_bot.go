package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

const MaxTelegramFileBytes int64 = 50 * 1024 * 1024 // 50 MB Telegram Bot API sendDocument limit

// BotScriptInfo summarizes a script for Telegram remote control.
type BotScriptInfo struct {
	ID          int64
	Name        string
	TriggerType string
	CronExpr    string
	Timezone    string
	Enabled     bool
	IsRunning   bool
	RunningExec int64
}

// BotRunningExec summarizes an active execution for /status.
type BotRunningExec struct {
	ExecID     int64
	ScriptName string
	Status     string
	Progress   int
	StartedAt  int64
}

// BotFileEntry summarizes a storage/ file or folder for /files and /get.
type BotFileEntry struct {
	Name    string
	RelPath string // relative to storage/, e.g. "outputs/report.csv"
	IsDir   bool
	Size    int64
}

// BotBackend decouples TelegramBot from db/runner/filemanager/scheduler to avoid import cycles.
type BotBackend interface {
	ListScripts(ctx context.Context) ([]BotScriptInfo, error)
	RunScript(ctx context.Context, scriptID int64) (int64, error)
	StopExecution(ctx context.Context, execID int64) error
	ListActiveExecutions(ctx context.Context) ([]BotRunningExec, error)
	UpdateSchedule(ctx context.Context, scriptID int64, triggerType, cronExpr string, enabled bool) error
	ValidateCron(expr string) error
	BuildAlarmCron(hour, minute int, days []time.Weekday) (string, error)
	ListStorageFiles(relSubdir string) ([]BotFileEntry, error)
	OpenStorageFile(relPath string) (filename string, size int64, r io.ReadCloser, err error)
	ClearDriverHistory(ctx context.Context) int
}

type pendingAsk struct {
	execID     int64
	scriptName string
	questionID string
	msgID      int64
	ch         chan string
}

// TelegramBot provides ultra-low-RAM two-way remote control via outbound HTTPS long-polling
// (zero open inbound ports), restricted strictly to AuthorizedChatID.
type TelegramBot struct {
	backend    BotBackend
	apiBaseURL string

	mu               sync.Mutex
	botToken         string
	authorizedChatID int64
	cancelPoll       context.CancelFunc
	pollWG           sync.WaitGroup

	askMu       sync.Mutex
	pendingAsks []*pendingAsk
}

// NewTelegramBot creates a two-way Telegram remote control manager.
func NewTelegramBot(backend BotBackend) *TelegramBot {
	return &TelegramBot{
		backend:    backend,
		apiBaseURL: "https://api.telegram.org",
	}
}

// Configure starts, stops, or hot-reloads the Telegram long-polling loop when settings change.
func (b *TelegramBot) Configure(parentCtx context.Context, botToken string, authorizedChatID int64) {
	botToken = strings.TrimSpace(botToken)

	b.mu.Lock()
	same := b.botToken == botToken && b.authorizedChatID == authorizedChatID && b.cancelPoll != nil
	if same {
		b.mu.Unlock()
		return
	}
	prevCancel := b.cancelPoll
	b.cancelPoll = nil
	b.botToken = botToken
	b.authorizedChatID = authorizedChatID
	b.mu.Unlock()

	if prevCancel != nil {
		prevCancel()
		b.pollWG.Wait()
	}

	if botToken == "" || authorizedChatID == 0 {
		return
	}

	pollCtx, cancel := context.WithCancel(parentCtx)
	b.mu.Lock()
	b.cancelPoll = cancel
	b.mu.Unlock()

	b.pollWG.Add(1)
	go func() {
		defer b.pollWG.Done()
		b.SyncCommands(pollCtx)
		b.pollLoop(pollCtx, botToken, authorizedChatID)
	}()
}

// Stop shuts down the long-polling goroutine cleanly.
func (b *TelegramBot) Stop() {
	b.mu.Lock()
	cancel := b.cancelPoll
	b.cancelPoll = nil
	b.mu.Unlock()
	if cancel != nil {
		cancel()
		b.pollWG.Wait()
	}
}

func (b *TelegramBot) credentials() (string, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.botToken, b.authorizedChatID
}

func (b *TelegramBot) apiURL(token, method string) string {
	base := strings.TrimRight(b.apiBaseURL, "/")
	if base == "" {
		base = "https://api.telegram.org"
	}
	return fmt.Sprintf("%s/bot%s/%s", base, token, method)
}

// SyncCommands updates Telegram's `/` command autocomplete menu with built-in commands
// plus one `/run_<script>` shortcut per configured script.
func (b *TelegramBot) SyncCommands(ctx context.Context) {
	token, chatID := b.credentials()
	if token == "" || chatID == 0 || b.backend == nil {
		return
	}

	type botCmd struct {
		Command     string `json:"command"`
		Description string `json:"description"`
	}
	cmds := []botCmd{
		{Command: "scripts", Description: "List all scripts with Run buttons"},
		{Command: "run", Description: "Run a script: /run <script_name>"},
		{Command: "status", Description: "Show running scripts & jobs"},
		{Command: "stop", Description: "Stop a job: /stop <exec_id>"},
		{Command: "schedule", Description: "Set cron, 24x7, alarm, or manual"},
		{Command: "files", Description: "Browse storage/ files"},
		{Command: "get", Description: "Download storage/ file (<50 MB)"},
		{Command: "clear", Description: "Clear bot messages from chat"},
		{Command: "help", Description: "Show all remote control commands"},
	}

	if scripts, err := b.backend.ListScripts(ctx); err == nil {
		seen := make(map[string]bool, len(cmds))
		for _, c := range cmds {
			seen[c.Command] = true
		}
		for _, sc := range scripts {
			if len(cmds) >= 95 {
				break
			}
			slug := sanitizeTelegramCmd("run_" + sc.Name)
			if slug == "" || seen[slug] {
				continue
			}
			seen[slug] = true
			desc := fmt.Sprintf("Run %s", sc.Name)
			if len(desc) > 250 {
				desc = desc[:250]
			}
			cmds = append(cmds, botCmd{Command: slug, Description: desc})
		}
	}

	payload, _ := json.Marshal(map[string]any{"commands": cmds})
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, b.apiURL(token, "setMyCommands"), bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

// AskQuestion sends an interactive question from a running script (`orch.ask`) to Telegram
// and blocks until the authorized user replies, the script stops, or timeout expires.
func (b *TelegramBot) AskQuestion(ctx context.Context, execID int64, scriptName, questionID, question string, timeout time.Duration) (string, error) {
	token, chatID := b.credentials()
	if token == "" || chatID == 0 {
		return "", errors.New("telegram bot not configured")
	}

	prompt := fmt.Sprintf(
		"❓ Question from %s (Run #%d)\n\n%s\n\n💬 Reply to this message within %ds to answer.",
		scriptName, execID, strings.TrimSpace(question), int(timeout.Seconds()),
	)
	msgID, err := b.sendText(ctx, token, chatID, prompt, nil)
	if err != nil {
		return "", err
	}

	pa := &pendingAsk{
		execID:     execID,
		scriptName: scriptName,
		questionID: questionID,
		msgID:      msgID,
		ch:         make(chan string, 1),
	}
	b.askMu.Lock()
	b.pendingAsks = append(b.pendingAsks, pa)
	b.askMu.Unlock()

	defer func() {
		b.askMu.Lock()
		for i, item := range b.pendingAsks {
			if item == pa {
				b.pendingAsks = append(b.pendingAsks[:i], b.pendingAsks[i+1:]...)
				break
			}
		}
		b.askMu.Unlock()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case ans := <-pa.ch:
		return ans, nil
	case <-timer.C:
		_, _ = b.sendText(context.Background(), token, chatID,
			fmt.Sprintf("⏱️ Question timed out for %s (Run #%d).", scriptName, execID), nil)
		return "", errors.New("question timed out")
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (b *TelegramBot) pollLoop(ctx context.Context, token string, authorizedChatID int64) {
	client := &http.Client{Timeout: 40 * time.Second}
	var offset int64

	type tgUser struct {
		ID int64 `json:"id"`
	}
	type tgChat struct {
		ID int64 `json:"id"`
	}
	type tgMessage struct {
		MessageID      int64      `json:"message_id"`
		From           *tgUser    `json:"from"`
		Chat           *tgChat    `json:"chat"`
		Text           string     `json:"text"`
		ReplyToMessage *tgMessage `json:"reply_to_message"`
	}
	type tgCallback struct {
		ID      string     `json:"id"`
		From    *tgUser    `json:"from"`
		Message *tgMessage `json:"message"`
		Data    string     `json:"data"`
	}
	type tgUpdate struct {
		UpdateID      int64       `json:"update_id"`
		Message       *tgMessage  `json:"message"`
		CallbackQuery *tgCallback `json:"callback_query"`
	}

	for {
		if ctx.Err() != nil {
			return
		}
		u := fmt.Sprintf("%s?timeout=25&offset=%d&allowed_updates=%s",
			b.apiURL(token, "getUpdates"), offset, `["message","callback_query"]`)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}

		var parsed struct {
			OK     bool       `json:"ok"`
			Result []tgUpdate `json:"result"`
		}
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&parsed)
		_ = resp.Body.Close()

		if decErr != nil || !parsed.OK {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}

		for _, upd := range parsed.Result {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			if upd.CallbackQuery != nil {
				cb := upd.CallbackQuery
				if cb.From == nil || cb.From.ID != authorizedChatID {
					continue
				}
				if cb.Message != nil && cb.Message.Chat != nil && cb.Message.Chat.ID != authorizedChatID {
					continue
				}
				go b.handleCallback(ctx, token, authorizedChatID, cb.ID, cb.Data)
				continue
			}
			if upd.Message != nil && upd.Message.Chat != nil && upd.Message.From != nil {
				if upd.Message.Chat.ID != authorizedChatID || upd.Message.From.ID != authorizedChatID {
					continue // Strict whitelist enforcement
				}
				var replyToID int64
				if upd.Message.ReplyToMessage != nil {
					replyToID = upd.Message.ReplyToMessage.MessageID
				}
				text := strings.TrimSpace(upd.Message.Text)
				if text != "" {
					go b.handleMessage(ctx, token, authorizedChatID, text, replyToID)
				}
			}
		}
	}
}

func (b *TelegramBot) handleCallback(ctx context.Context, token string, chatID int64, cbID, data string) {
	switch {
	case strings.HasPrefix(data, "run:"):
		id, err := strconv.ParseInt(strings.TrimPrefix(data, "run:"), 10, 64)
		if err != nil {
			b.answerCallback(ctx, token, cbID, "Invalid script")
			return
		}
		execID, err := b.backend.RunScript(ctx, id)
		if err != nil {
			b.answerCallback(ctx, token, cbID, "Failed: "+err.Error())
			_, _ = b.sendText(ctx, token, chatID, "❌ Failed to start script: "+err.Error(), nil)
			return
		}
		b.answerCallback(ctx, token, cbID, fmt.Sprintf("Started Run #%d", execID))
		_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("🚀 Started script (Run #%d)", execID), nil)

	case strings.HasPrefix(data, "stop:"):
		id, err := strconv.ParseInt(strings.TrimPrefix(data, "stop:"), 10, 64)
		if err != nil {
			b.answerCallback(ctx, token, cbID, "Invalid execution")
			return
		}
		if err := b.backend.StopExecution(ctx, id); err != nil {
			b.answerCallback(ctx, token, cbID, "Stop failed")
			_, _ = b.sendText(ctx, token, chatID, "❌ "+err.Error(), nil)
			return
		}
		b.answerCallback(ctx, token, cbID, fmt.Sprintf("Stopped #%d", id))
		_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("⏹️ Stopped Run #%d", id), nil)

	case strings.HasPrefix(data, "get:"):
		rel := strings.TrimPrefix(data, "get:")
		b.answerCallback(ctx, token, cbID, "Sending file...")
		b.handleGetFile(ctx, token, chatID, rel)

	case strings.HasPrefix(data, "dir:"):
		rel := strings.TrimPrefix(data, "dir:")
		b.answerCallback(ctx, token, cbID, "Opening folder...")
		b.handleListFiles(ctx, token, chatID, rel)
	}
}

func (b *TelegramBot) handleMessage(ctx context.Context, token string, chatID int64, text string, replyToMsgID int64) {
	// Non-command text -> route to pending orch.ask() question if any!
	if !strings.HasPrefix(text, "/") {
		if b.deliverAnswer(ctx, token, chatID, text, replyToMsgID) {
			return
		}
		_, _ = b.sendText(ctx, token, chatID, "💡 No script is waiting for an answer right now. Type /help or /scripts to control Micro-Orch.", nil)
		return
	}

	// Parse command (strip optional @BotUsername suffix)
	fields := strings.Fields(text)
	cmdRaw := strings.TrimPrefix(fields[0], "/")
	if at := strings.IndexByte(cmdRaw, '@'); at >= 0 {
		cmdRaw = cmdRaw[:at]
	}
	cmd := strings.ToLower(cmdRaw)
	rest := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))

	switch {
	case cmd == "start" || cmd == "help":
		b.sendHelp(ctx, token, chatID)
	case cmd == "scripts":
		b.handleScriptsCmd(ctx, token, chatID)
	case cmd == "run":
		b.handleRunByName(ctx, token, chatID, rest)
	case strings.HasPrefix(cmd, "run_"):
		target := strings.TrimPrefix(cmd, "run_")
		b.handleRunByName(ctx, token, chatID, target)
	case cmd == "status":
		b.handleStatusCmd(ctx, token, chatID)
	case cmd == "stop":
		b.handleStopCmd(ctx, token, chatID, rest)
	case cmd == "schedule":
		b.handleScheduleCmd(ctx, token, chatID, rest)
	case cmd == "files":
		b.handleListFiles(ctx, token, chatID, rest)
	case cmd == "get":
		b.handleGetFile(ctx, token, chatID, rest)
	case cmd == "reply":
		if rest == "" {
			_, _ = b.sendText(ctx, token, chatID, "Usage: /reply <your answer>", nil)
			return
		}
		if !b.deliverAnswer(ctx, token, chatID, rest, replyToMsgID) {
			_, _ = b.sendText(ctx, token, chatID, "No script is currently waiting for a reply.", nil)
		}
	case cmd == "clear":
		n := b.backend.ClearDriverHistory(ctx)
		_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("🧹 Cleared %d tracked bot messages.", n), nil)
	default:
		_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("Unknown command /%s. Type /help or /scripts.", cmd), nil)
	}
}

func (b *TelegramBot) deliverAnswer(ctx context.Context, token string, chatID int64, text string, replyToMsgID int64) bool {
	b.askMu.Lock()
	if len(b.pendingAsks) == 0 {
		b.askMu.Unlock()
		return false
	}
	var target *pendingAsk
	if replyToMsgID > 0 {
		for _, pa := range b.pendingAsks {
			if pa.msgID == replyToMsgID {
				target = pa
				break
			}
		}
	}
	if target == nil {
		target = b.pendingAsks[len(b.pendingAsks)-1]
	}
	b.askMu.Unlock()

	select {
	case target.ch <- text:
		_, _ = b.sendText(ctx, token, chatID,
			fmt.Sprintf("✅ Answer delivered to %s (Run #%d).", target.scriptName, target.execID), nil)
		return true
	default:
		return false
	}
}

func (b *TelegramBot) sendHelp(ctx context.Context, token string, chatID int64) {
	msg := strings.Join([]string{
		"🤖 Micro-Orch Remote Control",
		"",
		"/scripts — List scripts with quick Run buttons",
		"/run <name> — Run a script (or tap /run_<name>)",
		"/status — Show running jobs",
		"/stop <exec_id> — Stop a running job",
		"/schedule <name> 24x7 — Run continuously",
		"/schedule <name> alarm HH:MM [mon,wed,fri] — Alarm schedule",
		"/schedule <name> cron <5-field-expr> — Cron schedule",
		"/schedule <name> manual — Manual only",
		"/schedule <name> off — Disable schedule",
		"/files [subdir] — Browse storage/ folder",
		"/get <path> — Download file from storage/ (<50 MB)",
		"/clear — Clean up bot log messages",
		"",
		"💬 When a script calls orch.ask(\"...\"), simply reply in chat to answer it!",
	}, "\n")
	_, _ = b.sendText(ctx, token, chatID, msg, nil)
}

func (b *TelegramBot) handleScriptsCmd(ctx context.Context, token string, chatID int64) {
	scripts, err := b.backend.ListScripts(ctx)
	if err != nil {
		_, _ = b.sendText(ctx, token, chatID, "❌ Failed to list scripts: "+err.Error(), nil)
		return
	}
	if len(scripts) == 0 {
		_, _ = b.sendText(ctx, token, chatID, "No scripts configured yet. Create one in the Web Dashboard!", nil)
		return
	}

	var sb strings.Builder
	sb.WriteString("📜 Scripts (tap a button or use /run <name>):\n\n")
	var rows [][]map[string]string
	for _, sc := range scripts {
		state := sc.TriggerType
		if sc.CronExpr != "" {
			state = fmt.Sprintf("%s (%s)", sc.TriggerType, sc.CronExpr)
		}
		if !sc.Enabled {
			state += " [off]"
		}
		runTag := ""
		if sc.IsRunning {
			runTag = fmt.Sprintf(" 🟢 Running #%d", sc.RunningExec)
		}
		fmt.Fprintf(&sb, "• %s — %s%s\n", sc.Name, state, runTag)
		if len(rows) < 20 {
			rows = append(rows, []map[string]string{{
				"text":          "▶ Run " + sc.Name,
				"callback_data": fmt.Sprintf("run:%d", sc.ID),
			}})
		}
	}
	kb := map[string]any{"inline_keyboard": rows}
	_, _ = b.sendText(ctx, token, chatID, sb.String(), kb)
}

func (b *TelegramBot) findScript(ctx context.Context, query string) (*BotScriptInfo, []BotScriptInfo, error) {
	scripts, err := b.backend.ListScripts(ctx)
	if err != nil {
		return nil, nil, err
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil, scripts, nil
	}
	// Exact name or sanitized telegram command slug match
	for i := range scripts {
		if strings.ToLower(scripts[i].Name) == q || sanitizeTelegramCmd(scripts[i].Name) == q {
			return &scripts[i], scripts, nil
		}
	}
	// Prefix / substring match
	for i := range scripts {
		if strings.Contains(strings.ToLower(scripts[i].Name), q) {
			return &scripts[i], scripts, nil
		}
	}
	return nil, scripts, nil
}

func (b *TelegramBot) handleRunByName(ctx context.Context, token string, chatID int64, name string) {
	if strings.TrimSpace(name) == "" {
		b.handleScriptsCmd(ctx, token, chatID)
		return
	}
	sc, _, err := b.findScript(ctx, name)
	if err != nil {
		_, _ = b.sendText(ctx, token, chatID, "❌ Error: "+err.Error(), nil)
		return
	}
	if sc == nil {
		_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("❌ Script %q not found. Use /scripts to see all scripts.", name), nil)
		return
	}
	execID, err := b.backend.RunScript(ctx, sc.ID)
	if err != nil {
		_, _ = b.sendText(ctx, token, chatID, "❌ Failed to start: "+err.Error(), nil)
		return
	}
	_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("🚀 Started %s (Run #%d)", sc.Name, execID), nil)
}

func (b *TelegramBot) handleStatusCmd(ctx context.Context, token string, chatID int64) {
	active, err := b.backend.ListActiveExecutions(ctx)
	if err != nil {
		_, _ = b.sendText(ctx, token, chatID, "❌ Failed to read status: "+err.Error(), nil)
		return
	}
	if len(active) == 0 {
		_, _ = b.sendText(ctx, token, chatID, "✅ Idle — no scripts currently running or queued.", nil)
		return
	}
	var sb strings.Builder
	sb.WriteString("⚡ Active Executions:\n\n")
	var rows [][]map[string]string
	for _, ex := range active {
		fmt.Fprintf(&sb, "• #%d %s — %s (%d%%)\n", ex.ExecID, ex.ScriptName, ex.Status, ex.Progress)
		rows = append(rows, []map[string]string{{
			"text":          fmt.Sprintf("⏹ Stop #%d (%s)", ex.ExecID, ex.ScriptName),
			"callback_data": fmt.Sprintf("stop:%d", ex.ExecID),
		}})
	}
	_, _ = b.sendText(ctx, token, chatID, sb.String(), map[string]any{"inline_keyboard": rows})
}

func (b *TelegramBot) handleStopCmd(ctx context.Context, token string, chatID int64, arg string) {
	id, err := strconv.ParseInt(strings.TrimSpace(arg), 10, 64)
	if err != nil || id <= 0 {
		_, _ = b.sendText(ctx, token, chatID, "Usage: /stop <exec_id> (check IDs with /status)", nil)
		return
	}
	if err := b.backend.StopExecution(ctx, id); err != nil {
		_, _ = b.sendText(ctx, token, chatID, "❌ "+err.Error(), nil)
		return
	}
	_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("⏹️ Stopped Run #%d", id), nil)
}

func (b *TelegramBot) handleScheduleCmd(ctx context.Context, token string, chatID int64, arg string) {
	parts := strings.Fields(arg)
	if len(parts) < 2 {
		msg := strings.Join([]string{
			"⏰ Schedule Usage:",
			"/schedule <script> 24x7",
			"/schedule <script> alarm 07:30",
			"/schedule <script> alarm 07:30 mon,wed,fri",
			"/schedule <script> cron */15 * * * *",
			"/schedule <script> manual",
			"/schedule <script> off",
		}, "\n")
		_, _ = b.sendText(ctx, token, chatID, msg, nil)
		return
	}

	sc, _, err := b.findScript(ctx, parts[0])
	if err != nil || sc == nil {
		_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("❌ Script %q not found.", parts[0]), nil)
		return
	}

	mode := strings.ToLower(parts[1])
	switch mode {
	case "24x7":
		if err := b.backend.UpdateSchedule(ctx, sc.ID, "24x7", "", true); err != nil {
			_, _ = b.sendText(ctx, token, chatID, "❌ "+err.Error(), nil)
			return
		}
		_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("🔁 %s set to 24x7 continuous mode (enabled).", sc.Name), nil)

	case "manual":
		if err := b.backend.UpdateSchedule(ctx, sc.ID, "manual", "", true); err != nil {
			_, _ = b.sendText(ctx, token, chatID, "❌ "+err.Error(), nil)
			return
		}
		_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("🖐️ %s set to manual mode.", sc.Name), nil)

	case "off", "disable":
		if err := b.backend.UpdateSchedule(ctx, sc.ID, sc.TriggerType, sc.CronExpr, false); err != nil {
			_, _ = b.sendText(ctx, token, chatID, "❌ "+err.Error(), nil)
			return
		}
		_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("⏸️ Schedule disabled for %s.", sc.Name), nil)

	case "alarm":
		if len(parts) < 3 {
			_, _ = b.sendText(ctx, token, chatID, "Usage: /schedule <script> alarm HH:MM [mon,wed,fri]", nil)
			return
		}
		hm := strings.Split(parts[2], ":")
		if len(hm) != 2 {
			_, _ = b.sendText(ctx, token, chatID, "❌ Time must be HH:MM (24-hour, e.g., 07:30 or 21:00).", nil)
			return
		}
		h, err1 := strconv.Atoi(hm[0])
		m, err2 := strconv.Atoi(hm[1])
		if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
			_, _ = b.sendText(ctx, token, chatID, "❌ Invalid time. Use 00:00 to 23:59.", nil)
			return
		}
		var days []time.Weekday
		if len(parts) >= 4 && strings.ToLower(parts[3]) != "daily" && parts[3] != "*" {
			parsedDays, derr := parseWeekdays(parts[3])
			if derr != nil {
				_, _ = b.sendText(ctx, token, chatID, "❌ "+derr.Error(), nil)
				return
			}
			days = parsedDays
		}
		cronExpr, err := b.backend.BuildAlarmCron(h, m, days)
		if err != nil {
			_, _ = b.sendText(ctx, token, chatID, "❌ "+err.Error(), nil)
			return
		}
		if err := b.backend.UpdateSchedule(ctx, sc.ID, "cron", cronExpr, true); err != nil {
			_, _ = b.sendText(ctx, token, chatID, "❌ "+err.Error(), nil)
			return
		}
		_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("⏰ Alarm set for %s: %02d:%02d (cron: %s)", sc.Name, h, m, cronExpr), nil)

	case "cron":
		cronExpr := strings.Join(parts[2:], " ")
		if err := b.backend.ValidateCron(cronExpr); err != nil {
			_, _ = b.sendText(ctx, token, chatID, "❌ Invalid 5-field cron expression: "+err.Error(), nil)
			return
		}
		if err := b.backend.UpdateSchedule(ctx, sc.ID, "cron", cronExpr, true); err != nil {
			_, _ = b.sendText(ctx, token, chatID, "❌ "+err.Error(), nil)
			return
		}
		_, _ = b.sendText(ctx, token, chatID, fmt.Sprintf("📅 Cron schedule set for %s: %s", sc.Name, cronExpr), nil)

	default:
		_, _ = b.sendText(ctx, token, chatID, "❌ Unknown mode. Use: 24x7, alarm, cron, manual, or off.", nil)
	}
}

func (b *TelegramBot) handleListFiles(ctx context.Context, token string, chatID int64, subdir string) {
	subdir = strings.Trim(strings.TrimSpace(subdir), "/")
	subdir = strings.TrimPrefix(subdir, "storage/")
	if subdir == "storage" {
		subdir = ""
	}
	entries, err := b.backend.ListStorageFiles(subdir)
	if err != nil {
		_, _ = b.sendText(ctx, token, chatID, "❌ "+err.Error(), nil)
		return
	}
	header := "📁 storage/"
	if subdir != "" {
		header = "📁 storage/" + subdir + "/"
	}
	if len(entries) == 0 {
		_, _ = b.sendText(ctx, token, chatID, header+"\n(empty)", nil)
		return
	}

	var sb strings.Builder
	sb.WriteString(header + "\n\n")
	var rows [][]map[string]string
	for _, e := range entries {
		if e.IsDir {
			fmt.Fprintf(&sb, "📂 %s/\n", e.RelPath)
			if len(rows) < 15 && len("dir:"+e.RelPath) <= 64 {
				rows = append(rows, []map[string]string{{
					"text":          "📂 " + e.Name + "/",
					"callback_data": "dir:" + e.RelPath,
				}})
			}
		} else {
			fmt.Fprintf(&sb, "📄 %s (%s)\n", e.RelPath, humanBytes(e.Size))
			if len(rows) < 15 && e.Size <= MaxTelegramFileBytes && len("get:"+e.RelPath) <= 64 {
				rows = append(rows, []map[string]string{{
					"text":          "⬇ " + e.Name + " (" + humanBytes(e.Size) + ")",
					"callback_data": "get:" + e.RelPath,
				}})
			}
		}
	}
	sb.WriteString("\nUse /get <path> to download any file under 50 MB.")
	var kb any
	if len(rows) > 0 {
		kb = map[string]any{"inline_keyboard": rows}
	}
	_, _ = b.sendText(ctx, token, chatID, sb.String(), kb)
}

func (b *TelegramBot) handleGetFile(ctx context.Context, token string, chatID int64, relPath string) {
	relPath = strings.Trim(strings.TrimSpace(relPath), "/")
	relPath = strings.TrimPrefix(relPath, "storage/")
	if relPath == "" {
		_, _ = b.sendText(ctx, token, chatID, "Usage: /get <path inside storage/> (use /files to browse)", nil)
		return
	}

	filename, size, r, err := b.backend.OpenStorageFile(relPath)
	if err != nil {
		_, _ = b.sendText(ctx, token, chatID, "❌ Cannot open file: "+err.Error(), nil)
		return
	}
	defer r.Close()

	if size > MaxTelegramFileBytes {
		_, _ = b.sendText(ctx, token, chatID,
			fmt.Sprintf("❌ File %q is %s, which exceeds Telegram's 50 MB bot limit.", filename, humanBytes(size)), nil)
		return
	}

	if err := b.sendDocumentStream(ctx, token, chatID, "📎 storage/"+path.Clean(relPath), filename, r); err != nil {
		log.Printf("telegram bot sendDocument failed: %v", err)
		_, _ = b.sendText(ctx, token, chatID, "❌ Failed to send file: "+err.Error(), nil)
	}
}

func (b *TelegramBot) sendText(ctx context.Context, token string, chatID int64, text string, replyMarkup any) (int64, error) {
	payload := map[string]any{
		"chat_id": chatID,
		"text":    truncate(text, 4000),
	}
	if replyMarkup != nil {
		payload["reply_markup"] = replyMarkup
	}
	body, _ := json.Marshal(payload)
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, b.apiURL(token, "sendMessage"), bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return 0, fmt.Errorf("telegram sendMessage status %d", resp.StatusCode)
	}
	var parsed struct {
		OK     bool `json:"ok"`
		Result struct {
			MessageID int64 `json:"message_id"`
		} `json:"result"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&parsed)
	return parsed.Result.MessageID, nil
}

func (b *TelegramBot) sendDocumentStream(ctx context.Context, token string, chatID int64, caption, filename string, src io.Reader) error {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)

	go func() {
		defer pw.Close()
		_ = mw.WriteField("chat_id", strconv.FormatInt(chatID, 10))
		_ = mw.WriteField("caption", truncate(caption, 1000))
		fw, err := mw.CreateFormFile("document", filename)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(fw, io.LimitReader(src, MaxTelegramFileBytes+1)); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = mw.Close()
	}()

	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, b.apiURL(token, "sendDocument"), pr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := (&http.Client{Timeout: 2 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram sendDocument status %d", resp.StatusCode)
	}
	return nil
}

func (b *TelegramBot) answerCallback(ctx context.Context, token, cbID, text string) {
	payload, _ := json.Marshal(map[string]any{
		"callback_query_id": cbID,
		"text":              truncate(text, 180),
	})
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, b.apiURL(token, "answerCallbackQuery"), bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

func sanitizeTelegramCmd(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else if r == '-' || r == ' ' {
			b.WriteByte('_')
		}
		if b.Len() >= 32 {
			break
		}
	}
	return strings.Trim(b.String(), "_")
}

func parseWeekdays(raw string) ([]time.Weekday, error) {
	m := map[string]time.Weekday{
		"sun": time.Sunday, "0": time.Sunday,
		"mon": time.Monday, "1": time.Monday,
		"tue": time.Tuesday, "2": time.Tuesday,
		"wed": time.Wednesday, "3": time.Wednesday,
		"thu": time.Thursday, "4": time.Thursday,
		"fri": time.Friday, "5": time.Friday,
		"sat": time.Saturday, "6": time.Saturday,
	}
	var out []time.Weekday
	for _, tok := range strings.Split(strings.ToLower(raw), ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if len(tok) > 3 {
			tok = tok[:3]
		}
		d, ok := m[tok]
		if !ok {
			return nil, fmt.Errorf("unknown weekday %q (use sun,mon,tue,wed,thu,fri,sat)", tok)
		}
		out = append(out, d)
	}
	return out, nil
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
