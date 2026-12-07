package secrets

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/micro-orch/micro-orch/internal/db"
)

const (
	RevealDelayDuration  = 10 * time.Second
	RevealWindowDuration = 45 * time.Second
	backupFormatVersion  = "micro-orch-vault-v1"
)

var (
	ErrSecretNotFound     = errors.New("secrets: entry not found")
	ErrRevealNotFound     = errors.New("secrets: reveal request not found")
	ErrRevealTooEarly     = errors.New("secrets: 10-second reveal countdown has not completed")
	ErrRevealExpired      = errors.New("secrets: reveal token expired")
	ErrInvalidScope       = errors.New("secrets: scope must be 'global' or a JSON array of script IDs")
	ErrInvalidBackup      = errors.New("secrets: invalid or corrupted vault backup")
)

// Entry represents a stored secret or plaintext variable.
type Entry struct {
	ID        int64  `json:"id"`
	KeyName   string `json:"key_name"`
	Value     string `json:"value,omitempty"`
	IsSecret  bool   `json:"is_secret"`
	Scope     string `json:"scope"`
	UpdatedAt int64  `json:"updated_at"`
}

type pendingReveal struct {
	userID    int64
	secretID  int64
	readyAt   time.Time
	expiresAt time.Time
}

// Vault manages encrypted secrets, plaintext variables, backend-enforced 10s reveals,
// and password-encrypted backups.
type Vault struct {
	store     *db.DB
	masterKey []byte
	nowFunc   func() time.Time

	mu      sync.Mutex
	reveals map[string]pendingReveal
}

// NewVault constructs a Vault backed by store and encrypted with masterKey.
func NewVault(store *db.DB, masterKey []byte) *Vault {
	keyCopy := make([]byte, len(masterKey))
	copy(keyCopy, masterKey)
	return &Vault{
		store:     store,
		masterKey: keyCopy,
		nowFunc:   time.Now,
		reveals:   make(map[string]pendingReveal),
	}
}

// Set creates or updates a secret (AES-256-GCM encrypted) or plaintext variable.
func (v *Vault) Set(ctx context.Context, keyName, value string, isSecret bool, scope string) (int64, error) {
	keyName = strings.TrimSpace(keyName)
	if keyName == "" {
		return 0, errors.New("secrets: key_name is required")
	}
	if scope == "" {
		scope = "global"
	}
	if err := validateScope(scope); err != nil {
		return 0, err
	}

	var stored []byte
	var err error
	if isSecret {
		stored, err = EncryptAESGCM(v.masterKey, []byte(value))
		if err != nil {
			return 0, err
		}
	} else {
		stored = []byte(value)
	}

	isSecretInt := 0
	if isSecret {
		isSecretInt = 1
	}
	now := v.nowFunc().UTC().Unix()

	_, err = v.store.Write().ExecContext(ctx, `
INSERT INTO secrets_vars (key_name, value_enc, is_secret, scope, updated_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(key_name) DO UPDATE SET
	value_enc = excluded.value_enc,
	is_secret = excluded.is_secret,
	scope = excluded.scope,
	updated_at = excluded.updated_at`,
		keyName, stored, isSecretInt, scope, now,
	)
	if err != nil {
		return 0, fmt.Errorf("secrets: upsert %q: %w", keyName, err)
	}

	var id int64
	err = v.store.Read().QueryRowContext(ctx,
		`SELECT id FROM secrets_vars WHERE key_name = ?`, keyName,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("secrets: fetch id for %q: %w", keyName, err)
	}
	return id, nil
}

// List returns all vault entries. Secret values are intentionally omitted (empty string).
func (v *Vault) List(ctx context.Context) ([]Entry, error) {
	rows, err := v.store.Read().QueryContext(ctx,
		`SELECT id, key_name, value_enc, is_secret, scope, updated_at FROM secrets_vars ORDER BY key_name ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("secrets: list: %w", err)
	}
	defer rows.Close()

	var entries []Entry
	for rows.Next() {
		var e Entry
		var raw []byte
		var isSec int
		if err := rows.Scan(&e.ID, &e.KeyName, &raw, &isSec, &e.Scope, &e.UpdatedAt); err != nil {
			return nil, fmt.Errorf("secrets: scan entry: %w", err)
		}
		e.IsSecret = isSec == 1
		if !e.IsSecret {
			e.Value = string(raw)
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// Delete permanently removes a secret or variable by ID.
func (v *Vault) Delete(ctx context.Context, id int64) error {
	res, err := v.store.Write().ExecContext(ctx, `DELETE FROM secrets_vars WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("secrets: delete %d: %w", id, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrSecretNotFound
	}
	return nil
}

// ResolveForScript decrypts all global and script-scoped secrets/variables for injection
// into a Python worker's environment, and returns secretValues for the streaming log redactor.
func (v *Vault) ResolveForScript(ctx context.Context, scriptID int64) (env map[string]string, secretValues []string, err error) {
	rows, err := v.store.Read().QueryContext(ctx,
		`SELECT key_name, value_enc, is_secret, scope FROM secrets_vars`,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("secrets: resolve for script %d: %w", scriptID, err)
	}
	defer rows.Close()

	env = make(map[string]string)
	for rows.Next() {
		var keyName, scope string
		var raw []byte
		var isSec int
		if err := rows.Scan(&keyName, &raw, &isSec, &scope); err != nil {
			return nil, nil, fmt.Errorf("secrets: scan scoped entry: %w", err)
		}
		if !scopeMatches(scope, scriptID) {
			continue
		}
		if isSec == 1 {
			plain, err := DecryptAESGCM(v.masterKey, raw)
			if err != nil {
				return nil, nil, fmt.Errorf("secrets: decrypt %q: %w", keyName, err)
			}
			val := string(plain)
			env[keyName] = val
			if val != "" {
				secretValues = append(secretValues, val)
			}
		} else {
			env[keyName] = string(raw)
		}
	}
	return env, secretValues, rows.Err()
}

// RequestReveal initiates the backend-enforced 10-second countdown for revealing a secret.
func (v *Vault) RequestReveal(userID, secretID int64) (token string, readyAt time.Time, err error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, fmt.Errorf("secrets: generate reveal token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)

	now := v.nowFunc()
	readyAt = now.Add(RevealDelayDuration)
	expiresAt := now.Add(RevealWindowDuration)

	v.mu.Lock()
	v.pruneRevealsLocked(now)
	v.reveals[token] = pendingReveal{
		userID:    userID,
		secretID:  secretID,
		readyAt:   readyAt,
		expiresAt: expiresAt,
	}
	v.mu.Unlock()

	return token, readyAt, nil
}

// CompleteReveal validates that at least 10 seconds have elapsed on the server clock,
// consumes the single-use reveal token, decrypts the secret, and writes an audit log entry.
func (v *Vault) CompleteReveal(ctx context.Context, userID int64, token, ipAddress string) (string, error) {
	now := v.nowFunc()

	v.mu.Lock()
	req, ok := v.reveals[token]
	if !ok || req.userID != userID {
		v.mu.Unlock()
		return "", ErrRevealNotFound
	}
	if now.After(req.expiresAt) {
		delete(v.reveals, token)
		v.mu.Unlock()
		return "", ErrRevealExpired
	}
	if now.Before(req.readyAt) {
		v.mu.Unlock()
		return "", ErrRevealTooEarly
	}
	// Single-use: consume token immediately once eligible.
	delete(v.reveals, token)
	v.mu.Unlock()

	var keyName string
	var raw []byte
	var isSec int
	err := v.store.Read().QueryRowContext(ctx,
		`SELECT key_name, value_enc, is_secret FROM secrets_vars WHERE id = ?`, req.secretID,
	).Scan(&keyName, &raw, &isSec)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrSecretNotFound
	}
	if err != nil {
		return "", fmt.Errorf("secrets: read for reveal: %w", err)
	}

	var value string
	if isSec == 1 {
		plain, err := DecryptAESGCM(v.masterKey, raw)
		if err != nil {
			return "", err
		}
		value = string(plain)
	} else {
		value = string(raw)
	}

	// Write audit log record.
	_, err = v.store.Write().ExecContext(ctx, `
INSERT INTO audit_logs (user_id, action, target, ip_address, details, created_at)
VALUES (?, 'secret_reveal', ?, ?, 'backend 10s delay verified', ?)`,
		userID, keyName, ipAddress, now.UTC().Unix(),
	)
	if err != nil {
		return "", fmt.Errorf("secrets: write reveal audit log: %w", err)
	}

	return value, nil
}

func (v *Vault) pruneRevealsLocked(now time.Time) {
	for tok, req := range v.reveals {
		if now.After(req.expiresAt) {
			delete(v.reveals, tok)
		}
	}
}

type backupEnvelope struct {
	Format     string `json:"format"`
	Salt       string `json:"salt"`
	Ciphertext string `json:"ciphertext"`
}

type backupItem struct {
	KeyName  string `json:"key_name"`
	Value    string `json:"value"`
	IsSecret bool   `json:"is_secret"`
	Scope    string `json:"scope"`
}

// ExportEncryptedBackup exports all secrets and variables encrypted with a key derived
// from masterPassword using Argon2id + AES-256-GCM.
func (v *Vault) ExportEncryptedBackup(ctx context.Context, masterPassword string) ([]byte, error) {
	if masterPassword == "" {
		return nil, errors.New("secrets: master password is required for backup export")
	}

	rows, err := v.store.Read().QueryContext(ctx,
		`SELECT key_name, value_enc, is_secret, scope FROM secrets_vars ORDER BY key_name ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("secrets: export query: %w", err)
	}
	defer rows.Close()

	var items []backupItem
	for rows.Next() {
		var it backupItem
		var raw []byte
		var isSec int
		if err := rows.Scan(&it.KeyName, &raw, &isSec, &it.Scope); err != nil {
			return nil, fmt.Errorf("secrets: export scan: %w", err)
		}
		it.IsSecret = isSec == 1
		if it.IsSecret {
			plain, err := DecryptAESGCM(v.masterKey, raw)
			if err != nil {
				return nil, fmt.Errorf("secrets: decrypt %q for export: %w", it.KeyName, err)
			}
			it.Value = string(plain)
		} else {
			it.Value = string(raw)
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	payload, err := json.Marshal(items)
	if err != nil {
		return nil, fmt.Errorf("secrets: marshal backup items: %w", err)
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("secrets: generate backup salt: %w", err)
	}
	key := argon2.IDKey([]byte(masterPassword), salt, 2, 32*1024, 2, MasterKeySize)
	ct, err := EncryptAESGCM(key, payload)
	if err != nil {
		return nil, err
	}

	env := backupEnvelope{
		Format:     backupFormatVersion,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	return json.MarshalIndent(env, "", "  ")
}

// ImportEncryptedBackup decrypts a backup created by ExportEncryptedBackup and upserts all items.
func (v *Vault) ImportEncryptedBackup(ctx context.Context, backupData []byte, masterPassword string) (int, error) {
	if masterPassword == "" {
		return 0, errors.New("secrets: master password is required for backup import")
	}

	var env backupEnvelope
	if err := json.Unmarshal(backupData, &env); err != nil || env.Format != backupFormatVersion {
		return 0, ErrInvalidBackup
	}

	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) != 16 {
		return 0, ErrInvalidBackup
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return 0, ErrInvalidBackup
	}

	key := argon2.IDKey([]byte(masterPassword), salt, 2, 32*1024, 2, MasterKeySize)
	plain, err := DecryptAESGCM(key, ct)
	if err != nil {
		return 0, ErrDecryptFailed
	}

	var items []backupItem
	if err := json.Unmarshal(plain, &items); err != nil {
		return 0, ErrInvalidBackup
	}

	for _, it := range items {
		if _, err := v.Set(ctx, it.KeyName, it.Value, it.IsSecret, it.Scope); err != nil {
			return 0, err
		}
	}
	return len(items), nil
}

func validateScope(scope string) error {
	if scope == "global" {
		return nil
	}
	var ids []int64
	if err := json.Unmarshal([]byte(scope), &ids); err != nil {
		return ErrInvalidScope
	}
	return nil
}

func scopeMatches(scope string, scriptID int64) bool {
	if scope == "global" {
		return true
	}
	var ids []int64
	if err := json.Unmarshal([]byte(scope), &ids); err != nil {
		return false
	}
	return slices.Contains(ids, scriptID)
}
