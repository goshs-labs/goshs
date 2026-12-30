package httpserver

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// failingReader returns an error instead of EOF, like a dropped connection.
type failingReader struct{ data io.Reader }

func (r *failingReader) Read(p []byte) (int, error) {
	n, err := r.data.Read(p)
	if err == io.EOF {
		err = errors.New("connection reset")
	}
	return n, err
}

func putFile(fs *FileServer, target string, body io.Reader) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, target, body)
	r.Header.Set("X-CSRF-Token", "test-csrf")
	w := httptest.NewRecorder()
	fs.put(w, r)
	return w
}

// requireOnlyFile also makes sure no temp file is left in dir.
func requireOnlyFile(t *testing.T, dir, name, content string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err)
	require.Equal(t, content, string(got))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func TestPut_MaxUploadExceeded_KeepsExistingFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "file.txt"), []byte("ORIGINAL"), 0644))
	fs, cleanup := newTestFileServer(t, dir)
	defer cleanup()
	fs.MaxUpload = 5

	w := putFile(fs, "/file.txt", strings.NewReader("more than five bytes"))

	require.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
	requireOnlyFile(t, dir, "file.txt", "ORIGINAL")
}

func TestPut_AbortedBody_KeepsExistingFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "file.txt"), []byte("ORIGINAL"), 0644))
	fs, cleanup := newTestFileServer(t, dir)
	defer cleanup()

	w := putFile(fs, "/file.txt", &failingReader{strings.NewReader("PARTIAL")})

	require.Equal(t, http.StatusInternalServerError, w.Code)
	requireOnlyFile(t, dir, "file.txt", "ORIGINAL")
}

func TestPut_ReplacesExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file.txt")
	require.NoError(t, os.WriteFile(path, []byte("A LONGER ORIGINAL"), 0600))
	fs, cleanup := newTestFileServer(t, dir)
	defer cleanup()

	w := putFile(fs, "/file.txt", strings.NewReader("NEW"))

	require.Equal(t, http.StatusOK, w.Code)
	requireOnlyFile(t, dir, "file.txt", "NEW")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	}
}

func TestPut_ReadOnlyFileNotReplaced(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "file.txt")
	require.NoError(t, os.WriteFile(path, []byte("ORIGINAL"), 0444))
	t.Cleanup(func() { _ = os.Chmod(path, 0644) })
	fs, cleanup := newTestFileServer(t, dir)
	defer cleanup()

	w := putFile(fs, "/file.txt", strings.NewReader("NEW"))

	require.Equal(t, http.StatusInternalServerError, w.Code)
	requireOnlyFile(t, dir, "file.txt", "ORIGINAL")
}

func TestPut_WritesThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	link := filepath.Join(dir, "link.txt")
	require.NoError(t, os.WriteFile(target, []byte("ORIGINAL"), 0644))
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	fs, cleanup := newTestFileServer(t, dir)
	defer cleanup()

	w := putFile(fs, "/link.txt", strings.NewReader("NEW"))

	require.Equal(t, http.StatusOK, w.Code)
	got, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "NEW", string(got))
	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink)
}
