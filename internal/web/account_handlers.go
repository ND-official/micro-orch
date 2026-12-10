package web

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/micro-orch/micro-orch/internal/auth"
	"github.com/micro-orch/micro-orch/internal/notify"
	"github.com/micro-orch/micro-orch/internal/secrets"
)

func (s *Server) handle2FAStatus(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var totpEnc []byte
	var recoveryJSON string
	err := s.deps.Store.Read().QueryRowContext(r.Context(),
		`SELECT totp_secret_enc, recovery_codes_hash FROM users WHERE id = ?`, sess.UserID,
	).Scan(&totpEnc, &recoveryJSON)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load 2FA status")
		return
	}
	var hashes []string
	_ = json.Unmarshal([]byte(recoveryJSON), &hashes)
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":                  len(totpEnc) > 0,
		"recovery_codes_remaining": len(hashes),
	})
}

func (s *Server) handle2FASetup(w http.ResponseWriter, _ *http.Request, sess auth.Session) {
	if len(s.deps.MasterKey) != secrets.MasterKeySize {
		writeError(w, http.StatusInternalServerError, "master key unavailable")
		return
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate TOTP secret")
		return
	}
	s.pendingTOTPMu.Lock()
	s.pendingTOTP[sess.UserID] = secret
	s.pendingTOTPMu.Unlock()

	uri := auth.BuildOTPAuthURI("Micro-Orch", sess.Username, secret)
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secret,
		"otpauth_uri": uri,
	})
}

func (s *Server) handle2FAVerify(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	s.pendingTOTPMu.Lock()
	secret := s.pendingTOTP[sess.UserID]
	s.pendingTOTPMu.Unlock()
	if secret == "" {
		writeError(w, http.StatusBadRequest, "no pending 2FA setup found; generate a QR code first")
		return
	}

	if !auth.VerifyTOTPCode(secret, req.Code, time.Now().UTC()) {
		writeError(w, http.StatusBadRequest, "invalid 6-digit verification code — check your authenticator app and try again")
		return
	}

	totpEnc, err := secrets.EncryptAESGCM(s.deps.MasterKey, []byte(secret))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encrypt TOTP secret")
		return
	}

	plainCodes, codeHashes, err := auth.GenerateRecoveryCodes(5)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate recovery codes")
		return
	}
	hashesJSON, _ := json.Marshal(codeHashes)

	_, err = s.deps.Store.Write().ExecContext(r.Context(),
		`UPDATE users SET totp_secret_enc = ?, recovery_codes_hash = ? WHERE id = ?`,
		totpEnc, string(hashesJSON), sess.UserID,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save 2FA settings")
		return
	}

	s.pendingTOTPMu.Lock()
	delete(s.pendingTOTP, sess.UserID)
	s.pendingTOTPMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":        true,
		"recovery_codes": plainCodes,
	})
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var req struct {
		CurrentPassword string `json:"current_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	var passHash string
	if err := s.deps.Store.Read().QueryRowContext(r.Context(),
		`SELECT password_hash FROM users WHERE id = ?`, sess.UserID,
	).Scan(&passHash); err != nil {
		writeError(w, http.StatusInternalServerError, "user lookup failed")
		return
	}
	ok, err := auth.VerifyPassword(req.CurrentPassword, passHash)
	if err != nil || !ok {
		writeError(w, http.StatusUnauthorized, "current master password is incorrect")
		return
	}

	if _, err := s.deps.Store.Write().ExecContext(r.Context(),
		`UPDATE users SET totp_secret_enc = NULL, recovery_codes_hash = '[]' WHERE id = ?`, sess.UserID,
	); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to disable 2FA")
		return
	}

	s.pendingTOTPMu.Lock()
	delete(s.pendingTOTP, sess.UserID)
	s.pendingTOTPMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
}

func (s *Server) handleUpdateAccount(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewUsername     string `json:"new_username"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	var curUser, passHash string
	if err := s.deps.Store.Read().QueryRowContext(r.Context(),
		`SELECT username, password_hash FROM users WHERE id = ?`, sess.UserID,
	).Scan(&curUser, &passHash); err != nil {
		writeError(w, http.StatusInternalServerError, "user lookup failed")
		return
	}

	ok, err := auth.VerifyPassword(req.CurrentPassword, passHash)
	if err != nil || !ok {
		writeError(w, http.StatusUnauthorized, "current master password is incorrect")
		return
	}

	nextUser := strings.TrimSpace(req.NewUsername)
	if nextUser == "" {
		nextUser = curUser
	}
	nextHash := passHash
	if req.NewPassword != "" {
		if len(req.NewPassword) < 10 {
			writeError(w, http.StatusBadRequest, "new password must be at least 10 characters")
			return
		}
		hashed, err := auth.HashPassword(req.NewPassword)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to hash new password")
			return
		}
		nextHash = hashed
	}

	if _, err := s.deps.Store.Write().ExecContext(r.Context(),
		`UPDATE users SET username = ?, password_hash = ? WHERE id = ?`,
		nextUser, nextHash, sess.UserID,
	); err != nil {
		writeError(w, http.StatusConflict, fmt.Sprintf("could not update account: %v", err))
		return
	}

	if nextUser != curUser {
		s.sessions.UpdateUsername(sess.UserID, nextUser)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"updated":  true,
		"username": nextUser,
	})
}

func (s *Server) handleTestNotification(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	if s.deps.OnSettingsChanged != nil {
		s.deps.OnSettingsChanged(r.Context())
	}
	if s.deps.Dispatcher == nil || s.deps.Dispatcher.Count() == 0 {
		writeError(w, http.StatusBadRequest, "no notification bot configured — save your Telegram Bot Token and numeric User ID first")
		return
	}
	err := s.deps.Dispatcher.Dispatch(r.Context(), notify.Message{
		Title:     "Micro-Orch Test Notification",
		Status:    "ok",
		SummaryMD: "Your Micro-Orch notification channel is connected and working properly!",
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("notification delivery failed: %v (make sure you sent /start to your bot in Telegram first)", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}
