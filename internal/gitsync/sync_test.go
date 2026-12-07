package gitsync

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateRepoURLAndBranchSecurity(t *testing.T) {
	// Valid URLs
	if err := ValidateRepoURL("https://github.com/micro-orch/micro-orch.git"); err != nil {
		t.Fatalf("expected valid https URL, got %v", err)
	}

	// Reject flag injection, non-https, and embedded PATs
	badURLs := []string{
		"--upload-pack=evil",
		"http://github.com/user/repo.git",
		"file:///etc/passwd",
		"ssh://git@github.com/user/repo.git",
		"https://ghp_secret123@github.com/user/repo.git",
		"",
	}
	for _, u := range badURLs {
		if err := ValidateRepoURL(u); !errors.Is(err, ErrInvalidURL) {
			t.Fatalf("expected ErrInvalidURL for %q, got %v", u, err)
		}
	}

	// Valid branches
	if err := ValidateBranch("main"); err != nil {
		t.Fatalf("expected valid branch main, got %v", err)
	}
	if err := ValidateBranch("release/v1.0"); err != nil {
		t.Fatalf("expected valid branch release/v1.0, got %v", err)
	}

	// Reject bad branches
	for _, b := range []string{"-evil", "--exec=id", "main..evil", "bad branch"} {
		if err := ValidateBranch(b); !errors.Is(err, ErrInvalidBranch) {
			t.Fatalf("expected ErrInvalidBranch for %q, got %v", b, err)
		}
	}
}

func TestBaseGitArgsDisablesHooksAndUsesRuntimeHeader(t *testing.T) {
	args := baseGitArgs("ghp_mySecretToken")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "core.hooksPath=/dev/null") {
		t.Fatalf("expected core.hooksPath=/dev/null in git args, got %q", joined)
	}
	if !strings.Contains(joined, "http.extraHeader=AUTHORIZATION: basic ") {
		t.Fatalf("expected runtime http.extraHeader in git args, got %q", joined)
	}
	// Raw plaintext token must not appear unencoded.
	if strings.Contains(joined, "ghp_mySecretToken") {
		t.Fatal("raw plaintext token should be base64-encoded in basic auth header")
	}
}
