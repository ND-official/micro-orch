package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("SuperS3cret!Pass#2026")
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash prefix: %s", hash)
	}

	ok, err := VerifyPassword("SuperS3cret!Pass#2026", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password verification, got ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword("wrong-password", hash)
	if err != nil || ok {
		t.Fatalf("expected invalid password rejection, got ok=%v err=%v", ok, err)
	}
}

func TestTOTPGenerateAndVerify(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret() error = %v", err)
	}

	uri := BuildOTPAuthURI("Micro-Orch", "admin", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/Micro-Orch:admin?") {
		t.Fatalf("unexpected otpauth URI: %s", uri)
	}

	now := time.Date(2026, 12, 7, 10, 0, 15, 0, time.UTC)
	code, err := GenerateTOTPCode(secret, now)
	if err != nil {
		t.Fatalf("GenerateTOTPCode() error = %v", err)
	}

	// Exact window
	if !VerifyTOTPCode(secret, code, now) {
		t.Fatal("expected code to verify at exact time")
	}
	// +30s skew window
	if !VerifyTOTPCode(secret, code, now.Add(30*time.Second)) {
		t.Fatal("expected code to verify within +1 step skew")
	}
	// +90s should fail
	if VerifyTOTPCode(secret, code, now.Add(90*time.Second)) {
		t.Fatal("expected code to fail outside skew window")
	}
}

func TestRecoveryCodesSingleUse(t *testing.T) {
	plain, hashes, err := GenerateRecoveryCodes(5)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes() error = %v", err)
	}
	if len(plain) != 5 || len(hashes) != 5 {
		t.Fatalf("expected 5 codes and 5 hashes, got %d/%d", len(plain), len(hashes))
	}

	// Verify case/hyphen insensitivity and single-use consumption.
	matched, rem := ConsumeRecoveryCode(strings.ToLower(strings.ReplaceAll(plain[2], "-", "")), hashes)
	if !matched || len(rem) != 4 {
		t.Fatalf("expected match and 4 remaining, got matched=%v len=%d", matched, len(rem))
	}

	// Reusing the same code must fail.
	matchedAgain, rem2 := ConsumeRecoveryCode(plain[2], rem)
	if matchedAgain || len(rem2) != 4 {
		t.Fatalf("expected reused code to fail, got matched=%v len=%d", matchedAgain, len(rem2))
	}
}

func TestSessionManagerAndRateLimiter(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	sm := NewSessionManager(1 * time.Hour)
	sm.nowFunc = func() time.Time { return now }

	tok, _, err := sm.Create(1, "admin")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if sess, ok := sm.Validate(tok); !ok || sess.Username != "admin" {
		t.Fatalf("expected valid session, got ok=%v sess=%+v", ok, sess)
	}

	// Expire session
	now = now.Add(2 * time.Hour)
	if _, ok := sm.Validate(tok); ok {
		t.Fatal("expected expired session to be rejected")
	}

	// Rate limiter: 5 failures -> 15m lockout
	rlNow := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(5, 15*time.Minute)
	rl.nowFunc = func() time.Time { return rlNow }

	ip := "127.0.0.1"
	for i := 1; i <= 4; i++ {
		locked, _ := rl.RecordFailure(ip)
		if locked {
			t.Fatalf("did not expect lockout on attempt %d", i)
		}
	}
	locked, retryAfter := rl.RecordFailure(ip)
	if !locked || retryAfter != 15*time.Minute {
		t.Fatalf("expected 15m lockout on 5th failure, got locked=%v retryAfter=%v", locked, retryAfter)
	}
	if ok, _ := rl.Allow(ip); ok {
		t.Fatal("expected IP to be blocked during lockout")
	}

	// Advance past lockout
	rlNow = rlNow.Add(16 * time.Minute)
	if ok, _ := rl.Allow(ip); !ok {
		t.Fatal("expected IP to be allowed after lockout expires")
	}
}
