package runner

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const reqHashFileName = ".micro_orch_req.sha256"

// EnvManager prepares isolated Python environments using uv (with graceful fallback
// to system python3 when uv is unavailable in dev/CI environments).
type EnvManager struct {
	UVPath     string
	PythonPath string
}

// NewEnvManager discovers uv and python3 binaries on PATH.
func NewEnvManager() *EnvManager {
	uvPath, _ := exec.LookPath("uv")
	pyPath, _ := exec.LookPath("python3")
	if pyPath == "" {
		pyPath, _ = exec.LookPath("python")
	}
	return &EnvManager{
		UVPath:     uvPath,
		PythonPath: pyPath,
	}
}

// PrepareCommand resolves the executable and arguments for a script folder + entry file.
// 1. Folder with requirements.txt -> uv venv + cached uv pip install -> .venv/bin/python entryFile
// 2. Single file with PEP 723 (# /// script) -> uv run entryFile
// 3. Plain single file -> uv run --no-project entryFile (or python3 entryFile fallback)
func (em *EnvManager) PrepareCommand(ctx context.Context, folderPath, entryFile string, setupLog io.Writer) (string, []string, error) {
	entryPath := filepath.Join(folderPath, entryFile)
	if _, err := os.Stat(entryPath); err != nil {
		return "", nil, fmt.Errorf("runner: script entry file %q not found: %w", entryPath, err)
	}

	reqPath := filepath.Join(folderPath, "requirements.txt")
	_, reqErr := os.Stat(reqPath)
	hasReqs := reqErr == nil

	if hasReqs && em.UVPath != "" {
		venvPython, err := em.ensureVenvWithReqs(ctx, folderPath, reqPath, setupLog)
		if err != nil {
			return "", nil, err
		}
		return venvPython, []string{entryFile}, nil
	}

	if hasPEP723Metadata(entryPath) && em.UVPath != "" {
		return em.UVPath, []string{"run", entryFile}, nil
	}

	if em.UVPath != "" {
		return em.UVPath, []string{"run", "--no-project", entryFile}, nil
	}

	if em.PythonPath == "" {
		return "", nil, fmt.Errorf("runner: neither uv nor python3 found on PATH")
	}
	return em.PythonPath, []string{entryFile}, nil
}

func (em *EnvManager) ensureVenvWithReqs(ctx context.Context, folderPath, reqPath string, setupLog io.Writer) (string, error) {
	venvDir := filepath.Join(folderPath, ".venv")
	venvPython := filepath.Join(venvDir, "bin", "python")
	hashFile := filepath.Join(venvDir, reqHashFileName)

	reqBytes, err := os.ReadFile(reqPath)
	if err != nil {
		return "", fmt.Errorf("runner: read requirements.txt: %w", err)
	}
	sum := sha256.Sum256(reqBytes)
	wantHash := hex.EncodeToString(sum[:])

	if _, err := os.Stat(venvPython); err == nil {
		if prevHash, err := os.ReadFile(hashFile); err == nil && strings.TrimSpace(string(prevHash)) == wantHash {
			return venvPython, nil
		}
	}

	if _, err := os.Stat(venvPython); err != nil {
		if setupLog != nil {
			_, _ = fmt.Fprintf(setupLog, "[micro-orch] creating isolated .venv via uv...\n")
		}
		cmd := exec.CommandContext(ctx, em.UVPath, "venv", venvDir)
		cmd.Dir = folderPath
		cmd.Stdout = setupLog
		cmd.Stderr = setupLog
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("runner: uv venv failed: %w", err)
		}
	}

	if setupLog != nil {
		_, _ = fmt.Fprintf(setupLog, "[micro-orch] installing dependencies from requirements.txt via uv...\n")
	}
	installCmd := exec.CommandContext(ctx, em.UVPath, "pip", "install", "-r", reqPath, "--python", venvPython)
	installCmd.Dir = folderPath
	installCmd.Stdout = setupLog
	installCmd.Stderr = setupLog
	if err := installCmd.Run(); err != nil {
		return "", fmt.Errorf("runner: uv pip install failed: %w", err)
	}

	_ = os.WriteFile(hashFile, []byte(wantHash+"\n"), 0o600)
	return venvPython, nil
}

// hasPEP723Metadata checks the first 32 lines of a .py file for `# /// script`.
func hasPEP723Metadata(filePath string) bool {
	f, err := os.Open(filePath)
	if err != nil {
		return false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for i := 0; i < 32 && sc.Scan(); i++ {
		if strings.TrimSpace(sc.Text()) == "# /// script" {
			return true
		}
	}
	return false
}
