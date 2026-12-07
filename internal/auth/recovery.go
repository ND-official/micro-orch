package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

// Unambiguous alphanumeric alphabet (no 0/O, 1/I/L).
const recoveryAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// GenerateRecoveryCodes generates count single-use recovery codes (formatted XXXX-XXXX-XXXX)
// along with their SHA-256 hex hashes for database storage.
func GenerateRecoveryCodes(count int) (plain []string, hashes []string, err error) {
	if count <= 0 {
		count = 5
	}
	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)

	maxIdx := big.NewInt(int64(len(recoveryAlphabet)))
	for i := 0; i < count; i++ {
		var raw [12]byte
		for j := 0; j < len(raw); j++ {
			n, err := rand.Int(rand.Reader, maxIdx)
			if err != nil {
				return nil, nil, fmt.Errorf("auth: generate recovery code: %w", err)
			}
			raw[j] = recoveryAlphabet[n.Int64()]
		}
		code := fmt.Sprintf("%s-%s-%s", raw[0:4], raw[4:8], raw[8:12])
		plain = append(plain, code)
		hashes = append(hashes, hashRecoveryCode(code))
	}
	return plain, hashes, nil
}

// ConsumeRecoveryCode checks input against storedHashes in constant time.
// If matched, it returns true and a new slice with that hash removed (single-use).
func ConsumeRecoveryCode(input string, storedHashes []string) (matched bool, remaining []string) {
	candidate := hashRecoveryCode(input)
	remaining = make([]string, 0, len(storedHashes))
	for _, h := range storedHashes {
		if !matched && subtle.ConstantTimeCompare([]byte(candidate), []byte(h)) == 1 {
			matched = true
			continue
		}
		remaining = append(remaining, h)
	}
	return matched, remaining
}

func hashRecoveryCode(code string) string {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(code), "-", ""), " ", ""))
	sum := sha256.Sum256([]byte("micro-orch-recovery-v1:" + normalized))
	return hex.EncodeToString(sum[:])
}
