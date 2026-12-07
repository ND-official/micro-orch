package filemanager

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileManagerSandboxTraversalAndSymlinkDefense(t *testing.T) {
	wsDir := t.TempDir()

	// Place a sensitive file outside allowed subtrees (mimicking master.key at workspace root).
	if err := os.WriteFile(filepath.Join(wsDir, "master.key"), []byte("super-secret-key"), 0o600); err != nil {
		t.Fatalf("write master.key: %v", err)
	}

	fm, err := New(wsDir)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer fm.Close()

	// 1. Top-level List must only expose temp, scripts, storage (never master.key).
	top, err := fm.List("")
	if err != nil || len(top) != 3 {
		t.Fatalf("expected 3 top folders, got %d (err=%v)", len(top), err)
	}
	for _, e := range top {
		if e.Name == "master.key" {
			t.Fatal("master.key leaked in top-level listing")
		}
	}

	// 2. Direct access to master.key or path traversal must be rejected.
	var buf bytes.Buffer
	if _, err := fm.ReadStream("master.key", &buf); !errors.Is(err, ErrPathForbidden) {
		t.Fatalf("expected ErrPathForbidden for master.key, got %v", err)
	}
	if _, err := fm.ReadStream("temp/../../etc/passwd", &buf); !errors.Is(err, ErrPathTraversal) {
		t.Fatalf("expected ErrPathTraversal for ../ escape, got %v", err)
	}

	// 3. Symlink escape inside temp/ pointing to /etc/passwd must be blocked by os.Root.
	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(outsideFile, []byte("outside-secret"), 0o600)
	symlinkPath := filepath.Join(wsDir, "temp", "evil-link.txt")
	if err := os.Symlink(outsideFile, symlinkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := fm.ReadStream("temp/evil-link.txt", &buf); err == nil {
		t.Fatal("expected os.Root to block symlink escaping workspace")
	}
}

func TestFileManagerStreamingPreviewAndDelete(t *testing.T) {
	wsDir := t.TempDir()
	fm, err := New(wsDir)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer fm.Close()

	// Stream write > 32 KB (multiple chunks).
	payload := strings.Repeat("# Report Line\n", 4000)
	n, err := fm.WriteStream("storage/outputs/report.md", strings.NewReader(payload))
	if err != nil || n != int64(len(payload)) {
		t.Fatalf("WriteStream() n=%d err=%v", n, err)
	}

	// Stream read back and verify exact match.
	var out bytes.Buffer
	rn, err := fm.ReadStream("storage/outputs/report.md", &out)
	if err != nil || rn != n || out.String() != payload {
		t.Fatalf("ReadStream() mismatch: rn=%d err=%v", rn, err)
	}

	// Preview mode detection.
	prev, err := fm.ReadPreview("storage/outputs/report.md")
	if err != nil || prev.Mode != "markdown" || prev.Truncated {
		t.Fatalf("unexpected preview: mode=%q truncated=%v err=%v", prev.Mode, prev.Truncated, err)
	}

	// One-click absolute path.
	abs, err := fm.AbsPath("storage/outputs/report.md")
	if err != nil || !strings.HasSuffix(abs, filepath.Join("storage", "outputs", "report.md")) {
		t.Fatalf("unexpected AbsPath: %q err=%v", abs, err)
	}

	// Deleting protected top-level root must fail.
	if err := fm.Delete("storage"); !errors.Is(err, ErrPathForbidden) {
		t.Fatalf("expected ErrPathForbidden deleting top root, got %v", err)
	}

	// Deleting normal file must succeed.
	if err := fm.Delete("storage/outputs/report.md"); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
}
