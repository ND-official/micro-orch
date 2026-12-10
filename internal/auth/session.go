package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const (
	SessionCookieName    = "micro_orch_session"
	DefaultSessionTTL    = 24 * time.Hour
	MaxFailedAttempts    = 5
	DefaultLockoutWindow = 15 * time.Minute
)

// Session represents an authenticated admin session.
type Session struct {
	UserID    int64
	Username  string
	ExpiresAt time.Time
}

// SessionManager stores SHA-256 hashes of active session tokens in memory.
type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]Session
	ttl      time.Duration
	nowFunc  func() time.Time
}

// NewSessionManager creates a new in-memory session store.
func NewSessionManager(ttl time.Duration) *SessionManager {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	return &SessionManager{
		sessions: make(map[string]Session),
		ttl:      ttl,
		nowFunc:  time.Now,
	}
}

// Create generates a cryptographically random session token and stores its hash.
func (sm *SessionManager) Create(userID int64, username string) (string, Session, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", Session{}, fmt.Errorf("auth: generate session token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	hash := hashToken(token)

	now := sm.nowFunc()
	sess := Session{
		UserID:    userID,
		Username:  username,
		ExpiresAt: now.Add(sm.ttl),
	}

	sm.mu.Lock()
	sm.pruneLocked(now)
	sm.sessions[hash] = sess
	sm.mu.Unlock()

	return token, sess, nil
}

// Validate checks whether a raw session token is active and not expired.
func (sm *SessionManager) Validate(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	hash := hashToken(token)
	now := sm.nowFunc()

	sm.mu.RLock()
	sess, ok := sm.sessions[hash]
	sm.mu.RUnlock()
	if !ok {
		return Session{}, false
	}
	if now.After(sess.ExpiresAt) {
		sm.mu.Lock()
		delete(sm.sessions, hash)
		sm.mu.Unlock()
		return Session{}, false
	}
	return sess, true
}

// UpdateUsername updates the username across all active sessions for userID.
func (sm *SessionManager) UpdateUsername(userID int64, newUsername string) {
	sm.mu.Lock()
	for k, s := range sm.sessions {
		if s.UserID == userID {
			s.Username = newUsername
			sm.sessions[k] = s
		}
	}
	sm.mu.Unlock()
}

// Revoke removes a session token immediately.
func (sm *SessionManager) Revoke(token string) {
	if token == "" {
		return
	}
	sm.mu.Lock()
	delete(sm.sessions, hashToken(token))
	sm.mu.Unlock()
}

func (sm *SessionManager) pruneLocked(now time.Time) {
	for k, s := range sm.sessions {
		if now.After(s.ExpiresAt) {
			delete(sm.sessions, k)
		}
	}
}

// SetSessionCookie writes an HttpOnly, SameSite=Strict session cookie.
func SetSessionCookie(w http.ResponseWriter, token string, maxAge time.Duration, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(maxAge.Seconds()),
	})
}

// ClearSessionCookie expires the session cookie immediately.
func ClearSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type ipAttempt struct {
	failures    int
	lockedUntil time.Time
	lastSeen    time.Time
}

// RateLimiter enforces IP-based lockout after MaxFailedAttempts failed auth attempts.
type RateLimiter struct {
	mu          sync.Mutex
	attempts    map[string]*ipAttempt
	maxFailures int
	lockout     time.Duration
	nowFunc     func() time.Time
}

// NewRateLimiter creates an IP rate limiter (default: 5 failures -> 15m lockout).
func NewRateLimiter(maxFailures int, lockout time.Duration) *RateLimiter {
	if maxFailures <= 0 {
		maxFailures = MaxFailedAttempts
	}
	if lockout <= 0 {
		lockout = DefaultLockoutWindow
	}
	return &RateLimiter{
		attempts:    make(map[string]*ipAttempt),
		maxFailures: maxFailures,
		lockout:     lockout,
		nowFunc:     time.Now,
	}
}

// Allow returns true if ip is not currently locked out, along with remaining lockout duration.
func (rl *RateLimiter) Allow(ip string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFunc()
	rec, ok := rl.attempts[ip]
	if !ok {
		return true, 0
	}
	if !rec.lockedUntil.IsZero() && now.Before(rec.lockedUntil) {
		return false, rec.lockedUntil.Sub(now)
	}
	if !rec.lockedUntil.IsZero() && !now.Before(rec.lockedUntil) {
		delete(rl.attempts, ip)
	}
	return true, 0
}

// RecordFailure increments the failed attempt counter for ip and triggers lockout when reached.
func (rl *RateLimiter) RecordFailure(ip string) (locked bool, retryAfter time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFunc()
	rl.pruneLocked(now)

	rec, ok := rl.attempts[ip]
	if !ok {
		rec = &ipAttempt{}
		rl.attempts[ip] = rec
	}
	rec.lastSeen = now
	rec.failures++
	if rec.failures >= rl.maxFailures {
		rec.lockedUntil = now.Add(rl.lockout)
		return true, rl.lockout
	}
	return false, 0
}

// RecordSuccess clears any prior failure count for ip.
func (rl *RateLimiter) RecordSuccess(ip string) {
	rl.mu.Lock()
	delete(rl.attempts, ip)
	rl.mu.Unlock()
}

func (rl *RateLimiter) pruneLocked(now time.Time) {
	if len(rl.attempts) < 256 {
		return
	}
	cutoff := now.Add(-2 * rl.lockout)
	for ip, rec := range rl.attempts {
		if rec.lastSeen.Before(cutoff) && (rec.lockedUntil.IsZero() || now.After(rec.lockedUntil)) {
			delete(rl.attempts, ip)
		}
	}
}
