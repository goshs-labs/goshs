package httpserver

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Regression tests for GHSA-7768-5mfg-ph68: uploaded active content (HTML, SVG,
// extensionless sniffable files) must not run as script in the goshs origin.

func TestSendFile_UntrustedContentHeaders(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"xss.html":  "<script>alert(document.domain)</script>",
		"xss.svg":   `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>`,
		"xss.xhtml": `<html xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></html>`,
		"noext":     "<html><script>alert(1)</script></html>",
		"doc.pdf":   "%PDF-1.4",
		"notes.txt": "hello",
	}
	for n, c := range files {
		require.NoError(t, os.WriteFile(filepath.Join(root, n), []byte(c), 0644))
	}
	fs, _ := newTestFileServer(t, root)

	for name := range files {
		for _, q := range []string{"", "?download"} {
			t.Run(name+q, func(t *testing.T) {
				r := httptest.NewRequest(http.MethodGet, "/"+name+q, nil)
				w := httptest.NewRecorder()
				fs.handler(w, r)
				require.Equal(t, http.StatusOK, w.Code)
				// nosniff would block <script src> payloads served as .txt / extensionless.
				require.Empty(t, w.Header().Get("X-Content-Type-Options"))
				csp := w.Header().Get("Content-Security-Policy")
				if name == "doc.pdf" && q == "" {
					require.Empty(t, csp, "PDF must stay renderable in the preview iframe")
					return
				}
				require.True(t, strings.HasPrefix(csp, "sandbox "), "CSP: %q", csp)
				require.NotContains(t, csp, "allow-same-origin")
			})
		}
	}
}

func TestUntrustedContentMiddleware_WebDAV(t *testing.T) {
	h := untrustedContentMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><script>alert(1)</script></html>"))
	}))
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(m, "/x", nil))
		require.Empty(t, w.Header().Get("X-Content-Type-Options"))
		require.Contains(t, w.Header().Get("Content-Security-Policy"), "sandbox")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("PROPFIND", "/x", nil))
	require.Empty(t, w.Header().Get("Content-Security-Policy"))
}
