package db

import (
	"context"
	"fmt"
	"time"
)

type migration struct {
	version int
	name    string
	sql     string
}

var migrations = []migration{
	{
		version: 1,
		name:    "initial_schema",
		sql: `
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	totp_secret_enc BLOB,
	recovery_codes_hash TEXT NOT NULL DEFAULT '[]',
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS scripts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	folder_path TEXT NOT NULL,
	entry_file TEXT NOT NULL DEFAULT 'main.py',
	trigger_type TEXT NOT NULL DEFAULT 'manual' CHECK (trigger_type IN ('manual', 'cron', 'interval', '24x7', 'webhook')),
	cron_expr TEXT NOT NULL DEFAULT '',
	timezone TEXT NOT NULL DEFAULT 'UTC',
	gap_seconds INTEGER NOT NULL DEFAULT 0,
	is_one_time INTEGER NOT NULL DEFAULT 0,
	webhook_token_hash TEXT NOT NULL DEFAULT '',
	log_delivery TEXT NOT NULL DEFAULT 'file_md' CHECK (log_delivery IN ('file_md', 'file_html', 'link', 'both', 'none')),
	errors_only INTEGER NOT NULL DEFAULT 0,
	log_retention_days INTEGER NOT NULL DEFAULT 30,
	link_ttl_hours INTEGER NOT NULL DEFAULT 10,
	timeout_seconds INTEGER NOT NULL DEFAULT 0,
	memory_limit_mb INTEGER NOT NULL DEFAULT 0,
	next_run_at INTEGER,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS executions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	script_id INTEGER NOT NULL,
	trigger_source TEXT NOT NULL CHECK (trigger_source IN ('web', 'bot', 'cron', 'webhook', '24x7')),
	status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'success', 'failed', 'stopped', 'timeout')),
	exit_code INTEGER,
	summary_md TEXT NOT NULL DEFAULT '',
	log_file_path TEXT NOT NULL DEFAULT '',
	peak_ram_mb REAL NOT NULL DEFAULT 0,
	started_at INTEGER,
	finished_at INTEGER,
	created_at INTEGER NOT NULL,
	FOREIGN KEY (script_id) REFERENCES scripts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_executions_script_created
	ON executions(script_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_executions_status
	ON executions(status);

CREATE TABLE IF NOT EXISTS temp_links (
	token_hash TEXT PRIMARY KEY,
	execution_id INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	FOREIGN KEY (execution_id) REFERENCES executions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_temp_links_expires
	ON temp_links(expires_at);

CREATE TABLE IF NOT EXISTS secrets_vars (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	key_name TEXT NOT NULL UNIQUE,
	value_enc BLOB NOT NULL,
	is_secret INTEGER NOT NULL DEFAULT 1,
	scope TEXT NOT NULL DEFAULT 'global',
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics_history (
	timestamp INTEGER PRIMARY KEY,
	cpu_pct REAL NOT NULL,
	ram_used_mb REAL NOT NULL,
	ram_total_mb REAL NOT NULL,
	disk_used_gb REAL NOT NULL,
	disk_total_gb REAL NOT NULL,
	net_rx_kb REAL NOT NULL DEFAULT 0,
	net_tx_kb REAL NOT NULL DEFAULT 0,
	swap_used_mb REAL NOT NULL DEFAULT 0,
	active_scripts_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS system_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER,
	action TEXT NOT NULL,
	target TEXT NOT NULL DEFAULT '',
	ip_address TEXT NOT NULL DEFAULT '',
	details TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created
	ON audit_logs(created_at DESC);
`,
	},
	{
		version: 2,
		name:    "phase6_next_level",
		sql: `
ALTER TABLE scripts ADD COLUMN inputs_schema_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE scripts ADD COLUMN on_success_script_id INTEGER REFERENCES scripts(id) ON DELETE SET NULL;
ALTER TABLE scripts ADD COLUMN on_failure_script_id INTEGER REFERENCES scripts(id) ON DELETE SET NULL;
ALTER TABLE scripts ADD COLUMN max_retries INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scripts ADD COLUMN retry_backoff_sec INTEGER NOT NULL DEFAULT 30;
ALTER TABLE scripts ADD COLUMN anomaly_threshold_sec INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scripts ADD COLUMN git_repo_url TEXT NOT NULL DEFAULT '';
ALTER TABLE scripts ADD COLUMN git_branch TEXT NOT NULL DEFAULT 'main';
ALTER TABLE scripts ADD COLUMN git_secret_id INTEGER REFERENCES secrets_vars(id) ON DELETE SET NULL;
ALTER TABLE scripts ADD COLUMN last_synced_at INTEGER;

ALTER TABLE executions ADD COLUMN progress_pct INTEGER NOT NULL DEFAULT 0;
ALTER TABLE executions ADD COLUMN progress_msg TEXT NOT NULL DEFAULT '';
ALTER TABLE executions ADD COLUMN inputs_used_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE executions ADD COLUMN attempt_number INTEGER NOT NULL DEFAULT 1;
ALTER TABLE executions ADD COLUMN chain_depth INTEGER NOT NULL DEFAULT 0;
ALTER TABLE executions ADD COLUMN output_files_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE executions ADD COLUMN scheduled_at INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_executions_queue
	ON executions(status, scheduled_at, id);
`,
	},
}

// Migrate applies all pending schema migrations in version order inside transactions.
func (d *DB) Migrate(ctx context.Context) error {
	_, err := d.write.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	applied_at INTEGER NOT NULL
);`)
	if err != nil {
		return fmt.Errorf("db: create schema_migrations: %w", err)
	}

	for _, m := range migrations {
		var exists int
		err := d.write.QueryRowContext(ctx,
			`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, m.version,
		).Scan(&exists)
		if err != nil {
			return fmt.Errorf("db: check migration %d: %w", m.version, err)
		}
		if exists > 0 {
			continue
		}

		tx, err := d.write.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("db: begin migration %d (%s): %w", m.version, m.name, err)
		}

		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("db: apply migration %d (%s): %w", m.version, m.name, err)
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
			m.version, m.name, time.Now().UTC().Unix(),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("db: record migration %d (%s): %w", m.version, m.name, err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("db: commit migration %d (%s): %w", m.version, m.name, err)
		}
	}

	return nil
}
