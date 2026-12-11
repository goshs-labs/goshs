package httpserver

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"goshs.de/goshs/v2/options"
)

// Regression tests for GHSA-3q39-wmcx-q397 (?bulk and the share mint skipped
// the ACL when findEffectiveACL returned an error, discarding its fail-closed
// denyAllAuth) and GHSA-w9p6-x355-rrcc (?goshs-info ignored the webroot .goshs).

// brokenACLTree builds a webroot whose top-level .goshs is malformed JSON, so
// every lookup below it fails closed, plus a nested "gated" dir with a file.
func brokenACLTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, ".goshs"), []byte("{ this is not valid json"), 0o644))
	gated := filepath.Join(root, "gated")
	require.NoError(t, os.Mkdir(gated, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(gated, "secret.txt"), []byte("secret"), 0o644))
	return root
}

func TestBulkDownload_UnreadableACLFailsClosed(t *testing.T) {
	fs, _ := newTestFileServer(t, brokenACLTree(t))

	for _, target := range []string{"/gated/secret.txt", "/gated"} {
		r := httptest.NewRequest(http.MethodGet, "/?bulk&file="+target, nil)
		w := httptest.NewRecorder()
		fs.bulkDownload(w, r)
		require.Equal(t, http.StatusUnauthorized, w.Code, "bulk of %s with an unreadable ACL must be denied", target)
	}
}

// The walker must skip files whose own directory ACL cannot be read, even when
// the top-level selection is readable.
func TestBulkDownload_WalkerSkipsUnreadableNestedACL(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "public.txt"), []byte("pub"), 0o644))
	gated := filepath.Join(root, "gated")
	require.NoError(t, os.Mkdir(gated, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(gated, ".goshs"), []byte("{ broken"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(gated, "secret.txt"), []byte("secret"), 0o644))

	fs, _ := newTestFileServer(t, root)
	r := httptest.NewRequest(http.MethodGet, "/?bulk&file=/", nil)
	w := httptest.NewRecorder()
	fs.bulkDownload(w, r)
	require.Equal(t, http.StatusOK, w.Code)
	names := zipEntryNames(t, w.Body.Bytes())
	require.Contains(t, names, "public.txt")
	for _, n := range names {
		require.NotContains(t, n, "secret.txt", "file under an unreadable .goshs leaked into the archive")
	}
}

func TestCreateShareHandler_UnreadableACLFailsClosed(t *testing.T) {
	fs, cleanup := newTestFileServer(t, brokenACLTree(t))
	defer cleanup()
	fs.Pass = "somepassword"
	fs.IP = "127.0.0.1"

	r := httptest.NewRequest(http.MethodGet, "/gated/secret.txt?share", nil)
	r.Header.Set("X-CSRF-Token", "test-csrf")
	w := httptest.NewRecorder()
	fs.CreateShareHandler(w, r)
	require.Equal(t, http.StatusUnauthorized, w.Code, "a share token must not be minted under an unreadable ACL")
	require.Zero(t, fs.sharedLinksCount())
}

func TestGoshsInfo_HonoursWebrootACL(t *testing.T) {
	_, base := startGateServer(t, protectedWebroot(t), &options.Options{}, nil)

	resp, err := http.Get(base + "/?goshs-info")
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	r, _ := http.NewRequest(http.MethodGet, base+"/?goshs-info", nil)
	r.SetBasicAuth("user", "pass")
	resp, err = http.DefaultClient.Do(r)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

// Without a webroot .goshs the info endpoint stays public, and under
// --invisible it must still drop the connection rather than answer 401.
func TestGoshsInfo_OpenWebrootAndInvisible(t *testing.T) {
	_, base := startGateServer(t, t.TempDir(), &options.Options{}, nil)
	resp, err := http.Get(base + "/?goshs-info")
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	_, base = startGateServer(t, protectedWebroot(t), &options.Options{}, func(fs *FileServer) { fs.Invisible = true })
	_, answered := rawGet(t, base, http.MethodGet, "/?goshs-info")
	require.False(t, answered, "--invisible must not answer ?goshs-info, not even with a 401")
}
