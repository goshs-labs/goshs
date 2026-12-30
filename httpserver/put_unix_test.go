//go:build unix

package httpserver

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPut_NewFileHonoursUmask(t *testing.T) {
	dir := t.TempDir()
	fs, cleanup := newTestFileServer(t, dir)
	defer cleanup()
	defer syscall.Umask(syscall.Umask(0077))

	w := putFile(fs, "/file.txt", strings.NewReader("NEW"))

	require.Equal(t, http.StatusOK, w.Code)
	info, err := os.Stat(filepath.Join(dir, "file.txt"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestPut_KeepsOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to change the owner")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "file.txt")
	require.NoError(t, os.WriteFile(path, []byte("ORIGINAL"), 0600))
	require.NoError(t, os.Chown(path, 12345, 12346))
	fs, cleanup := newTestFileServer(t, dir)
	defer cleanup()

	w := putFile(fs, "/file.txt", strings.NewReader("NEW"))

	require.Equal(t, http.StatusOK, w.Code)
	info, err := os.Stat(path)
	require.NoError(t, err)
	st := info.Sys().(*syscall.Stat_t)
	require.Equal(t, uint32(12345), st.Uid)
	require.Equal(t, uint32(12346), st.Gid)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
}
