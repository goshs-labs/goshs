package httpserver

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func postUpload(fs *FileServer, body io.Reader, ctype string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/upload", body)
	r.Header.Set("Content-Type", ctype)
	r.Header.Set("X-CSRF-Token", "test-csrf")
	w := httptest.NewRecorder()
	fs.upload(w, r)
	return w
}

func TestUpload_SaveFailureIsReported(t *testing.T) {
	dir := t.TempDir()
	// a directory in the way makes the final rename fail
	require.NoError(t, os.Mkdir(filepath.Join(dir, "file.txt"), 0755))
	fs, cleanup := newTestFileServer(t, dir)
	defer cleanup()

	body, ctype := multipartUpload(t, "file.txt", "NEW")
	w := postUpload(fs, body, ctype)

	require.Equal(t, http.StatusInternalServerError, w.Code)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func TestUpload_BrokenBodyIsReported(t *testing.T) {
	dir := t.TempDir()
	fs, cleanup := newTestFileServer(t, dir)
	defer cleanup()

	w := postUpload(fs, strings.NewReader("no multipart"), "text/plain")
	require.Equal(t, http.StatusBadRequest, w.Code)

	body, ctype := multipartUpload(t, "file.txt", "DATA")
	// cut off in the middle of the file content
	cut := bytes.Index(body.Bytes(), []byte("DATA")) + 2
	w = postUpload(fs, bytes.NewReader(body.Bytes()[:cut]), ctype)
	require.Equal(t, http.StatusBadRequest, w.Code)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestUpload_SkippedFileIsReported(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "old.txt"), []byte("ORIGINAL"), 0644))
	fs, cleanup := newTestFileServer(t, dir)
	defer cleanup()
	fs.NoDelete = true

	body := &bytes.Buffer{}
	mw := multipart.NewWriter(body)
	for _, name := range []string{"old.txt", "new.txt"} {
		part, err := mw.CreateFormFile("file", name)
		require.NoError(t, err)
		_, err = part.Write([]byte("NEW"))
		require.NoError(t, err)
	}
	require.NoError(t, mw.Close())
	w := postUpload(fs, body, mw.FormDataContentType())

	require.Equal(t, http.StatusForbidden, w.Code)
	require.Contains(t, w.Body.String(), "1 of 2 files")
	got, err := os.ReadFile(filepath.Join(dir, "old.txt"))
	require.NoError(t, err)
	require.Equal(t, "ORIGINAL", string(got))
	// the other file is still stored
	got, err = os.ReadFile(filepath.Join(dir, "new.txt"))
	require.NoError(t, err)
	require.Equal(t, "NEW", string(got))
}
