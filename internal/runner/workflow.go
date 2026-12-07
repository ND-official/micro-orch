package runner

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/micro-orch/micro-orch/internal/db"
)

const (
	MaxChainDepth     = 5
	MaxInputValueSize = 4096
	InputEnvPrefix    = "ORCH_INPUT_"
)

var (
	inputKeyRe          = regexp.MustCompile(`^[A-Z0-9_]{1,32}$`)
	ErrInvalidInputKey  = errors.New("runner: invalid input key (must match ^[A-Z0-9_]{1,32}$)")
	ErrInputValueTooBig = errors.New("runner: input value exceeds 4 KB limit")
	ErrChainCycle       = errors.New("runner: circular script chain detected")
)

// ValidateAndBuildInputEnv validates user-supplied run inputs and returns safe
// ORCH_INPUT_<KEY>=<VALUE> pairs. Prevents overriding PATH, LD_PRELOAD, PYTHONPATH, etc.
func ValidateAndBuildInputEnv(inputs map[string]string) ([]string, error) {
	if len(inputs) == 0 {
		return nil, nil
	}
	env := make([]string, 0, len(inputs))
	for rawKey, val := range inputs {
		key := strings.ToUpper(strings.TrimSpace(rawKey))
		if !inputKeyRe.MatchString(key) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidInputKey, rawKey)
		}
		if len(val) > MaxInputValueSize {
			return nil, fmt.Errorf("%w: key %q", ErrInputValueTooBig, key)
		}
		if strings.ContainsRune(val, '\x00') {
			return nil, fmt.Errorf("runner: input %q contains null byte", key)
		}
		env = append(env, InputEnvPrefix+key+"="+val)
	}
	return env, nil
}

// ParseInlineRunArgs parses stateless single-line bot args like ["url=https://a", "quality=720p"].
func ParseInlineRunArgs(args []string) map[string]string {
	out := make(map[string]string)
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(k))
		if inputKeyRe.MatchString(key) && len(v) <= MaxInputValueSize {
			out[key] = v
		}
	}
	return out
}

// ValidateChainNoCycle runs a DFS over the script chaining graph to guarantee that
// setting (onSuccessID, onFailureID) on scriptID will not create a cycle (e.g. A -> B -> A).
func ValidateChainNoCycle(ctx context.Context, store *db.DB, scriptID int64, onSuccessID, onFailureID *int64) error {
	if (onSuccessID != nil && *onSuccessID == scriptID) || (onFailureID != nil && *onFailureID == scriptID) {
		return ErrChainCycle
	}

	adj := make(map[int64][]int64)
	rows, err := store.Read().QueryContext(ctx,
		`SELECT id, on_success_script_id, on_failure_script_id FROM scripts`)
	if err != nil {
		return fmt.Errorf("runner: load chain graph: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var id int64
		var succ, fail sql.NullInt64
		if err := rows.Scan(&id, &succ, &fail); err != nil {
			continue
		}
		if id == scriptID {
			continue // override with proposed edges below
		}
		if succ.Valid {
			adj[id] = append(adj[id], succ.Int64)
		}
		if fail.Valid {
			adj[id] = append(adj[id], fail.Int64)
		}
	}

	if onSuccessID != nil {
		adj[scriptID] = append(adj[scriptID], *onSuccessID)
	}
	if onFailureID != nil {
		adj[scriptID] = append(adj[scriptID], *onFailureID)
	}

	// DFS from proposed targets to see if we can reach scriptID.
	visited := make(map[int64]bool)
	var stack []int64
	stack = append(stack, adj[scriptID]...)
	for len(stack) > 0 {
		curr := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if curr == scriptID {
			return ErrChainCycle
		}
		if visited[curr] {
			continue
		}
		visited[curr] = true
		stack = append(stack, adj[curr]...)
	}
	return nil
}

// ComputeRetryDelay calculates exponential backoff: baseSec * 2^(attempt-1).
func ComputeRetryDelay(baseSec, attempt int) time.Duration {
	if baseSec <= 0 {
		baseSec = 30
	}
	if attempt < 1 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 10 {
		shift = 10
	}
	return time.Duration(baseSec*(1<<shift)) * time.Second
}

// ComputeAnomalyThreshold returns the duration threshold after which a running non-24x7
// script triggers a one-time anomaly warning (either explicit override or 3x average of last 5 successes).
func ComputeAnomalyThreshold(ctx context.Context, store *db.DB, scriptID int64, explicitSec int) time.Duration {
	if explicitSec > 0 {
		return time.Duration(explicitSec) * time.Second
	}

	rows, err := store.Read().QueryContext(ctx, `
SELECT (finished_at - started_at)
FROM executions
WHERE script_id = ? AND status = 'success' AND started_at IS NOT NULL AND finished_at IS NOT NULL AND finished_at >= started_at
ORDER BY id DESC LIMIT 5`, scriptID)
	if err != nil {
		return 0
	}
	defer rows.Close()

	var totalSec int64
	var count int64
	for rows.Next() {
		var d int64
		if err := rows.Scan(&d); err == nil {
			totalSec += d
			count++
		}
	}
	if count < 2 {
		return 0
	}
	avgSec := float64(totalSec) / float64(count)
	thresh := time.Duration(avgSec*3.0) * time.Second
	if thresh < 10*time.Second {
		thresh = 10 * time.Second
	}
	return thresh
}
