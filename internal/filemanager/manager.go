package filemanager

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	StreamBufferSize = 32 * 1024       // 32 KB zero-RAM streaming chunks
	MaxPreviewBytes  = 2 * 1024 * 1024 // 2 MB cap for browser previews

	// HTMLPreviewCSP enforces strict isolation when rendering .html previews in an iframe.
	HTMLPreviewCSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data: blob:; font-src data:;"
)

var (
	ErrPathForbidden = errors.New("filemanager: path is outside allowed workspace directories (temp, scripts, storage)")
	ErrPathTraversal = errors.New("filemanager: invalid or escaping path")
)

var allowedRoots = map[string]bool{
	"temp":    true,
	"scripts": true,
	"storage": true,
}

// Entry describes a file or directory inside the sandboxed workspace.
type Entry struct {
	Name    string `json:"name"`
	RelPath string `json:"rel_path"`
	AbsPath string `json:"abs_path"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mod_time"`
}

// PreviewResult contains capped file content and rendering metadata for the browser viewer.
type PreviewResult struct {
	RelPath   string `json:"rel_path"`
	Mode      string `json:"mode"` // "html", "markdown", "code", "text"
	Content   string `json:"content"`
	Truncated bool   `json:"truncated"`
}

// Manager provides kernel-confined (os.Root) file operations over ~/micro-orch-data/{temp,scripts,storage}.
type Manager struct {
	baseDir string
	root    *os.Root
}

// New initializes the workspace folders and opens a kernel-confined os.Root handle.
func New(workspaceDir string) (*Manager, error) {
	absBase, err := filepath.Abs(workspaceDir)
	if err != nil {
		return nil, fmt.Errorf("filemanager: resolve workspace dir: %w", err)
	}

	requiredDirs := []string{
		filepath.Join(absBase, "temp"),
		filepath.Join(absBase, "scripts"),
		filepath.Join(absBase, "storage", "logs"),
		filepath.Join(absBase, "storage", "outputs"),
	}
	for _, d := range requiredDirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("filemanager: create %s: %w", d, err)
		}
	}

	root, err := os.OpenRoot(absBase)
	if err != nil {
		return nil, fmt.Errorf("filemanager: open os.Root: %w", err)
	}

	return &Manager{
		baseDir: absBase,
		root:    root,
	}, nil
}

// Close releases the underlying os.Root directory file descriptor.
func (m *Manager) Close() error {
	if m.root != nil {
		return m.root.Close()
	}
	return nil
}

// List returns entries in relDir. Passing "" or "." returns the 3 top-level workspace folders.
func (m *Manager) List(relDir string) ([]Entry, error) {
	trimmed := strings.TrimSpace(relDir)
	if trimmed == "" || trimmed == "." || trimmed == "/" {
		var top []Entry
		for _, name := range []string{"temp", "scripts", "storage"} {
			info, err := m.root.Stat(name)
			if err != nil {
				continue
			}
			top = append(top, Entry{
				Name:    name,
				RelPath: name,
				AbsPath: filepath.Join(m.baseDir, name),
				IsDir:   true,
				Size:    info.Size(),
				ModTime: info.ModTime().UTC().Unix(),
			})
		}
		return top, nil
	}

	clean, err := sanitizeWorkspacePath(trimmed)
	if err != nil {
		return nil, err
	}

	f, err := m.root.Open(clean)
	if err != nil {
		return nil, fmt.Errorf("filemanager: open dir %q: %w", clean, err)
	}
	defer f.Close()

	dirEntries, err := f.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("filemanager: read dir %q: %w", clean, err)
	}

	out := make([]Entry, 0, len(dirEntries))
	for _, de := range dirEntries {
		info, err := de.Info()
		if err != nil {
			continue
		}
		childRel := path.Join(clean, de.Name())
		out = append(out, Entry{
			Name:    de.Name(),
			RelPath: childRel,
			AbsPath: filepath.Join(m.baseDir, filepath.FromSlash(childRel)),
			IsDir:   de.IsDir(),
			Size:    info.Size(),
			ModTime: info.ModTime().UTC().Unix(),
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// MkdirAll creates a directory and any missing parent directories strictly inside os.Root.
func (m *Manager) MkdirAll(relDir string) error {
	clean, err := sanitizeWorkspacePath(relDir)
	if err != nil {
		return err
	}

	parts := strings.Split(clean, "/")
	cur := ""
	for _, p := range parts {
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		if _, err := m.root.Stat(cur); err == nil {
			continue
		}
		if err := m.root.Mkdir(cur, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("filemanager: mkdir %q: %w", cur, err)
		}
	}
	return nil
}

// WriteStream writes data from r to relPath using fixed 32 KB chunks (zero full-file RAM buffering).
func (m *Manager) WriteStream(relPath string, r io.Reader) (int64, error) {
	clean, err := sanitizeWorkspacePath(relPath)
	if err != nil {
		return 0, err
	}
	parent := path.Dir(clean)
	if parent != "." && parent != "" {
		if err := m.MkdirAll(parent); err != nil {
			return 0, err
		}
	}

	f, err := m.root.OpenFile(clean, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, fmt.Errorf("filemanager: open for write %q: %w", clean, err)
	}
	defer f.Close()

	buf := make([]byte, StreamBufferSize)
	n, err := io.CopyBuffer(f, r, buf)
	if err != nil {
		return n, fmt.Errorf("filemanager: stream write %q: %w", clean, err)
	}
	return n, nil
}

// OpenFileRead opens a non-directory file inside os.Root and returns its base name, size, and ReadCloser.
func (m *Manager) OpenFileRead(relPath string) (string, int64, io.ReadCloser, error) {
	clean, err := sanitizeWorkspacePath(relPath)
	if err != nil {
		return "", 0, nil, err
	}
	f, err := m.root.Open(clean)
	if err != nil {
		return "", 0, nil, fmt.Errorf("filemanager: open %q: %w", clean, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return "", 0, nil, fmt.Errorf("filemanager: stat %q: %w", clean, err)
	}
	if info.IsDir() {
		_ = f.Close()
		return "", 0, nil, fmt.Errorf("filemanager: %q is a directory", clean)
	}
	return path.Base(clean), info.Size(), f, nil
}

// ReadStream streams relPath directly to w using fixed 32 KB chunks.
func (m *Manager) ReadStream(relPath string, w io.Writer) (int64, error) {
	clean, err := sanitizeWorkspacePath(relPath)
	if err != nil {
		return 0, err
	}

	f, err := m.root.Open(clean)
	if err != nil {
		return 0, fmt.Errorf("filemanager: open for read %q: %w", clean, err)
	}
	defer f.Close()

	buf := make([]byte, StreamBufferSize)
	n, err := io.CopyBuffer(w, f, buf)
	if err != nil {
		return n, fmt.Errorf("filemanager: stream read %q: %w", clean, err)
	}
	return n, nil
}

// ReadPreview reads up to MaxPreviewBytes for in-browser Code/Preview rendering.
func (m *Manager) ReadPreview(relPath string) (PreviewResult, error) {
	clean, err := sanitizeWorkspacePath(relPath)
	if err != nil {
		return PreviewResult{}, err
	}

	f, err := m.root.Open(clean)
	if err != nil {
		return PreviewResult{}, fmt.Errorf("filemanager: open preview %q: %w", clean, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxPreviewBytes+1))
	if err != nil {
		return PreviewResult{}, fmt.Errorf("filemanager: read preview %q: %w", clean, err)
	}

	truncated := len(data) > MaxPreviewBytes
	if truncated {
		data = data[:MaxPreviewBytes]
	}

	return PreviewResult{
		RelPath:   clean,
		Mode:      detectPreviewMode(clean),
		Content:   string(data),
		Truncated: truncated,
	}, nil
}

// Delete removes a file or directory recursively strictly inside os.Root (never deleting the 3 top roots).
func (m *Manager) Delete(relPath string) error {
	clean, err := sanitizeWorkspacePath(relPath)
	if err != nil {
		return err
	}
	if allowedRoots[clean] {
		return ErrPathForbidden
	}
	return m.removeRecursive(clean)
}

func (m *Manager) removeRecursive(clean string) error {
	info, err := m.root.Lstat(clean)
	if err != nil {
		return fmt.Errorf("filemanager: stat %q: %w", clean, err)
	}
	if !info.IsDir() {
		return m.root.Remove(clean)
	}

	f, err := m.root.Open(clean)
	if err != nil {
		return err
	}
	entries, readErr := f.ReadDir(-1)
	_ = f.Close()
	if readErr != nil {
		return readErr
	}

	for _, de := range entries {
		if err := m.removeRecursive(path.Join(clean, de.Name())); err != nil {
			return err
		}
	}
	return m.root.Remove(clean)
}

// AbsPath validates relPath via os.Root and returns its absolute path for one-click copy.
func (m *Manager) AbsPath(relPath string) (string, error) {
	clean, err := sanitizeWorkspacePath(relPath)
	if err != nil {
		return "", err
	}
	if _, err := m.root.Stat(clean); err != nil {
		return "", err
	}
	return filepath.Join(m.baseDir, filepath.FromSlash(clean)), nil
}

func sanitizeWorkspacePath(raw string) (string, error) {
	raw = strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	if raw == "" || strings.HasPrefix(raw, "/") || strings.Contains(raw, "\x00") {
		return "", ErrPathTraversal
	}
	clean := path.Clean(raw)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", ErrPathTraversal
	}
	top := clean
	if idx := strings.IndexByte(clean, '/'); idx >= 0 {
		top = clean[:idx]
	}
	if !allowedRoots[top] {
		return "", ErrPathForbidden
	}
	return clean, nil
}

func detectPreviewMode(relPath string) string {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".html", ".htm":
		return "html"
	case ".md", ".markdown":
		return "markdown"
	case ".py", ".json", ".yaml", ".yml", ".toml", ".sh", ".js", ".css", ".sql":
		return "code"
	default:
		return "text"
	}
}
