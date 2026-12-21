package httpserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
)

// withStreamRejection forces the Windows ':' handling on for one test.
func withStreamRejection(t *testing.T) {
	t.Helper()
	old := rejectStreamNames
	rejectStreamNames = true
	t.Cleanup(func() { rejectStreamNames = old })
}

// NTFS stream spellings ("name::$DATA", "name:stream") alias the real file on
// Windows and slipped past the .goshs guard and block list on HTTP and WebDAV
// (GHSA-8cm9-r3wh-pf4x). sanitizePath must refuse them there.
func TestSanitizePath_RejectsStreamNamesOnWindows(t *testing.T) {
	withStreamRejection(t)
	root := t.TempDir()
	for _, p := range []string{
		"/secret.txt::$DATA",
		"/.goshs::$DATA",
		"/.goshs:$DATA",
		"/report.docx:payload",
		"/sub:x/file.txt",
		"/file.txt:Zone.Identifier",
	} {
		_, err := sanitizePath(root, p)
		require.Error(t, err, p)
	}
	_, err := sanitizePath(root, "/sub/file.txt")
	require.NoError(t, err)
}

// On non-Windows systems ':' is a normal file name character and must keep
// working.
func TestSanitizePath_AllowsColonElsewhere(t *testing.T) {
	old := rejectStreamNames
	rejectStreamNames = false
	t.Cleanup(func() { rejectStreamNames = old })

	root := t.TempDir()
	abs, err := sanitizePath(root, "/log-12:00.txt")
	require.NoError(t, err)
	require.Equal(t, filepath.Join(root, "log-12:00.txt"), abs)
}

func TestHTTP_StreamAliasesRefused(t *testing.T) {
	withStreamRejection(t)
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "secret.txt"), []byte("TOPSECRET"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, ".goshs"), []byte(`{"block":["secret.txt"]}`), 0o644))

	fs, cleanup := newTestFileServer(t, root)
	defer cleanup()

	// GET of the block-listed file / ACL via a stream alias.
	for _, p := range []string{"/secret.txt::$DATA", "/.goshs::$DATA"} {
		w := httptest.NewRecorder()
		fs.handler(w, httptest.NewRequest(http.MethodGet, p, nil))
		require.Equal(t, http.StatusBadRequest, w.Code, p)
		require.NotContains(t, w.Body.String(), "TOPSECRET", p)
		require.NotContains(t, w.Body.String(), "block", p)
	}

	// PUT over the ACL via a stream alias.
	w := httptest.NewRecorder()
	fs.put(w, httptest.NewRequest(http.MethodPut, "/.goshs::$DATA", strings.NewReader("{}")))
	require.Equal(t, http.StatusBadRequest, w.Code)

	// DELETE of the ACL via a stream alias.
	w = httptest.NewRecorder()
	fs.deleteFile(w, httptest.NewRequest(http.MethodDelete, "/.goshs::$DATA", nil))
	require.Equal(t, http.StatusBadRequest, w.Code)

	got, err := os.ReadFile(filepath.Join(root, ".goshs"))
	require.NoError(t, err)
	require.Equal(t, `{"block":["secret.txt"]}`, string(got))
}

func TestWebDAV_StreamAliasesRefused(t *testing.T) {
	withStreamRejection(t)
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "secret.txt"), []byte("TOPSECRET"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, ".goshs"), []byte(`{"block":["secret.txt"]}`), 0o644))

	fs, cleanup := newTestFileServer(t, root)
	defer cleanup()

	// The guard in front of the WebDAV handler.
	for _, m := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		w := httptest.NewRecorder()
		ok := fs.webdavEnforceACL(w, httptest.NewRequest(m, "/secret.txt::$DATA", nil))
		require.False(t, ok, m)
	}

	// The FileSystem layer (also reached by MOVE/COPY destinations).
	afs := webdavACLFileSystem{srv: fs, root: webdav.Dir(root)}
	ctx := context.Background()
	_, err := afs.OpenFile(ctx, "/secret.txt::$DATA", os.O_RDONLY, 0)
	require.True(t, errors.Is(err, os.ErrNotExist), err)
	require.Error(t, afs.RemoveAll(ctx, "/.goshs::$DATA"))
	require.Error(t, afs.Rename(ctx, "/secret.txt", "/x.txt:stream"))
	_, err = os.Stat(filepath.Join(root, ".goshs"))
	require.NoError(t, err)
}
