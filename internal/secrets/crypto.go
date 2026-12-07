package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	MasterKeySize = 32 // AES-256
	gcmNonceSize  = 12
)

var (
	ErrInvalidKeySize   = errors.New("secrets: master key must be 32 bytes")
	ErrCiphertextShort  = errors.New("secrets: ciphertext too short")
	ErrDecryptFailed    = errors.New("secrets: decryption failed or data tampered")
)

// LoadOrGenerateMasterKey loads the 32-byte AES-256 master key from systemd
// LoadCredential ($CREDENTIALS_DIRECTORY/master.key) if available, otherwise
// from keyPath (creating it with 0600 permissions if it does not exist).
func LoadOrGenerateMasterKey(keyPath string) ([]byte, error) {
	if credDir := os.Getenv("CREDENTIALS_DIRECTORY"); credDir != "" {
		credPath := filepath.Join(credDir, "master.key")
		if key, err := readKeyFile(credPath); err == nil {
			return key, nil
		}
	}

	if key, err := readKeyFile(keyPath); err == nil {
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	key := make([]byte, MasterKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("secrets: generate master key: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, fmt.Errorf("secrets: create key dir: %w", err)
	}

	encoded := []byte(hex.EncodeToString(key) + "\n")
	if err := os.WriteFile(keyPath, encoded, 0o600); err != nil {
		return nil, fmt.Errorf("secrets: write master key: %w", err)
	}
	return key, nil
}

func readKeyFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) == MasterKeySize {
		return raw, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == MasterKeySize*2 {
		decoded, err := hex.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("secrets: decode hex master key: %w", err)
		}
		return decoded, nil
	}
	return nil, ErrInvalidKeySize
}

// EncryptAESGCM encrypts plaintext using AES-256-GCM with a fresh random 12-byte nonce.
// Output format: [12-byte nonce][ciphertext + GCM auth tag].
func EncryptAESGCM(key, plaintext []byte) ([]byte, error) {
	if len(key) != MasterKeySize {
		return nil, ErrInvalidKeySize
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("secrets: new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("secrets: new gcm: %w", err)
	}

	nonce := make([]byte, gcmNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("secrets: generate nonce: %w", err)
	}

	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return sealed, nil
}

// DecryptAESGCM decrypts and authenticates a blob created by EncryptAESGCM.
func DecryptAESGCM(key, blob []byte) ([]byte, error) {
	if len(key) != MasterKeySize {
		return nil, ErrInvalidKeySize
	}
	if len(blob) < gcmNonceSize+16 {
		return nil, ErrCiphertextShort
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("secrets: new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("secrets: new gcm: %w", err)
	}

	nonce := blob[:gcmNonceSize]
	ciphertext := blob[gcmNonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}
