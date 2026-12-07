package gitsync

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	branchRe         = regexp.MustCompile(`^[a-zA-Z0-9._/-]{1,128}$`)
	ErrInvalidURL    = errors.New("gitsync: repository URL must be a valid https:// URL without embedded credentials")
	ErrInvalidBranch = errors.New("gitsync: invalid git branch name")
)

// SyncOptions configures a secure shallow clone or pull into DestDir.
type SyncOptions struct {
	RepoURL string
	Branch  string
	DestDir string
	Token   string // Optional PAT from Secrets Vault; NEVER written to .git/config
}

// ValidateRepoURL enforces https:// scheme, rejects flag injection (leading '-'),
// and forbids embedding credentials inside the URL.
func ValidateRepoURL(rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" || strings.HasPrefix(rawURL, "-") {
		return ErrInvalidURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return ErrInvalidURL
	}
	if strings.ContainsAny(rawURL, "\r\n\x00") {
		return ErrInvalidURL
	}
	return nil
}

// ValidateBranch rejects leading '-' (flag injection) and unsafe characters.
func ValidateBranch(branch string) error {
	branch = strings.TrimSpace(branch)
	if branch == "" || strings.HasPrefix(branch, "-") || strings.Contains(branch, "..") {
		return ErrInvalidBranch
	}
	if !branchRe.MatchString(branch) {
		return ErrInvalidBranch
	}
	return nil
}

// SyncRepo performs a shallow clone (if DestDir/.git does not exist) or a hard-reset
// shallow pull (if it already exists) with:
//   - core.hooksPath=/dev/null (blocks malicious repo hooks)
//   - runtime http.extraHeader auth (zero plaintext PAT in .git/config)
//   - strict -- argument separator and token redaction in error messages
func SyncRepo(ctx context.Context, opts SyncOptions) error {
	if err := ValidateRepoURL(opts.RepoURL); err != nil {
		return err
	}
	branch := strings.TrimSpace(opts.Branch)
	if branch == "" {
		branch = "main"
	}
	if err := ValidateBranch(branch); err != nil {
		return err
	}
	if opts.DestDir == "" {
		return errors.New("gitsync: destination directory is required")
	}

	gitDir := filepath.Join(opts.DestDir, ".git")
	_, statErr := os.Stat(gitDir)

	if statErr != nil {
		// Fresh shallow clone
		if err := os.MkdirAll(filepath.Dir(opts.DestDir), 0o700); err != nil {
			return fmt.Errorf("gitsync: create parent dir: %w", err)
		}
		args := baseGitArgs(opts.Token)
		args = append(args, "clone", "--depth", "1", "--single-branch", "--branch", branch, "--", opts.RepoURL, opts.DestDir)
		return runGit(ctx, "", args, opts.Token)
	}

	// Existing repo: shallow fetch + hard reset
	fetchArgs := baseGitArgs(opts.Token)
	fetchArgs = append(fetchArgs, "fetch", "--depth", "1", "origin", "--", branch)
	if err := runGit(ctx, opts.DestDir, fetchArgs, opts.Token); err != nil {
		return err
	}

	resetArgs := []string{"-c", "core.hooksPath=/dev/null", "reset", "--hard", "FETCH_HEAD"}
	return runGit(ctx, opts.DestDir, resetArgs, opts.Token)
}

func baseGitArgs(token string) []string {
	args := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "credential.helper=",
	}
	if token != "" {
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
		args = append(args, "-c", "http.extraHeader=AUTHORIZATION: basic "+basic)
	}
	return args
}

func runGit(ctx context.Context, workDir string, args []string, secretToken string) error {
	cmd := exec.CommandContext(ctx, "git", args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	// Prevent git from hanging waiting for interactive terminal password prompts.
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")

	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(combined.String())
		if secretToken != "" {
			msg = strings.ReplaceAll(msg, secretToken, "[REDACTED]")
			basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + secretToken))
			msg = strings.ReplaceAll(msg, basic, "[REDACTED]")
		}
		return fmt.Errorf("gitsync: git failed: %w (%s)", err, msg)
	}
	return nil
}
