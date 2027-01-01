package httpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"goshs.de/goshs/v2/options"
)

const hiddenDir = "zq-hidden-root"

// hideWebrootServer serves a webroot with a recognisable name.
func hideWebrootServer(t *testing.T, mode string, prep func(*FileServer)) *httptest.Server {
	t.Helper()
	root := filepath.Join(t.TempDir(), hiddenDir)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "sub"), 0o755))
	for name, content := range map[string]string{
		"a.txt": "x", "blocked.txt": "x", "bad.tpl": "{{.Nope}}", ".goshs": `{"block":["blocked.txt"]}`,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(content), 0o644))
	}
	require.NoError(t, os.WriteFile(filepath.Join(root, "locked.txt"), []byte("x"), 0o000))
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Symlink(filepath.Join(root, "a.txt"), filepath.Join(root, "link")))
	}
	fs, cleanup := newTestFileServer(t, root)
	t.Cleanup(cleanup)
	fs.IP, fs.Port = "127.0.0.1", 8000
	fs.MyKey = filepath.Join(filepath.Dir(root), hiddenDir+"-key.pem")
	fs.CLI, fs.Embedded = true, true
	fs.Options = &options.Options{Template: true, FTPKeyFile: fs.MyKey}
	prep(fs)
	mux := NewCustomMux()
	fs.SetupMux(mux, mode)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// leaks sends each "METHOD path" request and returns those whose response
// contains the webroot.
func leaks(t *testing.T, srv *httptest.Server, requests []string) []string {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var found []string
	for _, line := range requests {
		method, path, _ := strings.Cut(line, " ")
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader("data"))
		require.NoError(t, err)
		req.Header.Set("X-CSRF-Token", "test-csrf")
		req.Header.Set("Depth", "1")
		req.Header.Set("Destination", srv.URL+"/nodir/y")
		resp, err := client.Do(req)
		require.NoError(t, err, line)
		var b strings.Builder
		_ = resp.Write(&b) // status, headers and body
		resp.Body.Close()
		if strings.Contains(b.String(), hiddenDir) {
			found = append(found, line)
		}
	}
	return found
}

var webRequests = []string{
	"GET /", "GET /sub/", "GET /?json", "GET /?goshs-info", "GET /a.txt", "GET /missing",
	"GET /locked.txt", "GET /blocked.txt", "GET /.goshs", "GET /a.txt/x", "GET /bad.tpl?tpl",
	"GET /?search=txt", "GET /?bulk", "GET /?bulk&file=missing", "GET /?bulk&file=blocked.txt",
	"GET /missing?embedded", "GET /missing?share", "GET /a.txt?share", "GET /?token=x", "GET /?redirect",
	"GET /?chatDown", "GET /?catcher-api=list", "GET /?smtp=x", "GET /?cbDown", "GET /missing?static",
	"PUT /nodir/x", "PUT /sub", "PUT /locked.txt", "PUT /blocked.txt", "PUT /.goshs",
	"DELETE /missing", "DELETE /.goshs", "DELETE /blocked.txt", "DELETE /a.txt/x", "DELETE /",
	"POST /upload", "POST /sub?mkdir", "POST /a.txt/x?mkdir", "POST /?chatUpload", "POST /missing",
}

func TestHideWebroot_Web(t *testing.T) {
	// The routes really leak without the flag, or this test proves nothing.
	open := leaks(t, hideWebrootServer(t, "web", func(*FileServer) {}), webRequests)
	require.Subset(t, open, []string{"GET /", "GET /?goshs-info", "GET /missing", "PUT /nodir/x", "DELETE /blocked.txt"})

	srv := hideWebrootServer(t, "web", func(fs *FileServer) { fs.HideWebroot = true })
	require.Empty(t, leaks(t, srv, webRequests))
}

func TestHideWebroot_Webdav(t *testing.T) {
	srv := hideWebrootServer(t, "webdav", func(fs *FileServer) { fs.HideWebroot = true })
	var requests []string
	for _, m := range []string{"GET", "PROPFIND", "PUT", "MKCOL", "COPY", "MOVE", "LOCK", "PROPPATCH", "DELETE"} {
		for _, p := range []string{"/", "/missing", "/locked.txt", "/blocked.txt", "/a.txt/x", "/nodir/x"} {
			requests = append(requests, m+" "+p)
		}
	}
	require.Empty(t, leaks(t, srv, requests))
}

// A blocked file must not be told apart from a missing one by the error text.
func TestHideWebroot_BlockedReadsLikeMissing(t *testing.T) {
	srv := hideWebrootServer(t, "web", func(fs *FileServer) { fs.HideWebroot = true })
	body := func(p string) string {
		resp, err := http.Get(srv.URL + p)
		require.NoError(t, err)
		defer resp.Body.Close()
		var b strings.Builder
		_ = resp.Write(&b)
		_, after, _ := strings.Cut(b.String(), "\r\n\r\n")
		return after
	}
	require.Equal(t, body("/missing.txt"), body("/blocked.txt"))
}

func TestHideWebroot_Info(t *testing.T) {
	srv := hideWebrootServer(t, "web", func(fs *FileServer) { fs.HideWebroot = true })
	resp, err := http.Get(srv.URL + "/?goshs-info")
	require.NoError(t, err)
	defer resp.Body.Close()
	var info map[string]string
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&info))
	require.Equal(t, "hidden", info["webroot"])
	require.Equal(t, "hidden", info["my-key"])
	for k, v := range info {
		require.NotContains(t, v, string(filepath.Separator), k)
	}
}

func TestDisplayPath(t *testing.T) {
	root := t.TempDir()
	fs := &FileServer{Webroot: root, UploadFolder: root}
	abs := filepath.Join(root, "sub", "x.txt")
	require.Equal(t, abs, fs.displayPath(abs))
	fs.HideWebroot = true
	require.Equal(t, "/sub/x.txt", fs.displayPath(abs))
}
