package httpserver

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

// esbuild wraps the modules in a closure and drops unused functions, so an
// inline handler that globals.js does not put on window is a dead button:
// deleteSelected and toggleAllChecks were (#420).
func TestIndexHandlersExposedInBundle(t *testing.T) {
	html, err := static.ReadFile("static/templates/index.html")
	require.NoError(t, err)
	bundle, err := static.ReadFile("static/js/main.min.js")
	require.NoError(t, err)

	handlers := regexp.MustCompile(`\bon[a-z]+="([A-Za-z]+)\(`).FindAllSubmatch(html, -1)
	require.NotEmpty(t, handlers)
	for _, h := range handlers {
		exposed := regexp.MustCompile(`[{,]` + string(h[1]) + `:`).Match(bundle)
		require.Truef(t, exposed, "%s is not exposed on window, see globals.js and run make generate", h[1])
	}
}

func TestIndex_ShareMenuOnlyWithAuth(t *testing.T) {
	for _, pass := range []string{"", "secret"} {
		fs, cleanup := newTestFileServer(t, t.TempDir())
		fs.Pass = pass
		w := httptest.NewRecorder()
		fs.handler(w, httptest.NewRequest(http.MethodGet, "/", nil))
		cleanup()
		require.Equal(t, http.StatusOK, w.Code)
		if pass == "" {
			require.NotContains(t, w.Body.String(), `id="ctx-share"`)
		} else {
			require.Contains(t, w.Body.String(), `id="ctx-share"`)
		}
	}
}

// On Windows GOSHS~1 is the 8.3 name of .goshs, and a multipart upload of that
// name replaced the ACL file. A hard link stands in for the short name here.
func TestUpload_GoshsShortName_Blocked(t *testing.T) {
	webroot := t.TempDir()
	const acl = `{"block":["secret.txt"]}`
	sub := filepath.Join(webroot, "sub")
	require.NoError(t, os.Mkdir(sub, 0755))
	for _, dir := range []string{webroot, sub} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, ".goshs"), []byte(acl), 0644))
		if err := os.Link(filepath.Join(dir, ".goshs"), filepath.Join(dir, "GOSHS~1")); err != nil {
			t.Skipf("hard links not available: %v", err)
		}
	}
	fs, cleanup := newTestFileServer(t, webroot)
	defer cleanup()

	upload := func(name string) {
		body, ctype := multipartUpload(t, name, "EVIL")
		r := httptest.NewRequest(http.MethodPost, "/upload", body)
		r.Header.Set("Content-Type", ctype)
		r.Header.Set("X-CSRF-Token", "test-csrf")
		fs.upload(httptest.NewRecorder(), r)
	}
	for _, name := range []string{"GOSHS~1", "sub/GOSHS~1"} {
		upload(name)
		got, err := os.ReadFile(filepath.Join(webroot, name))
		require.NoError(t, err)
		require.Equal(t, acl, string(got), name)
	}

	// An ordinary name with a tilde still uploads.
	upload("notes~1.txt")
	require.FileExists(t, filepath.Join(webroot, "notes~1.txt"))
}
