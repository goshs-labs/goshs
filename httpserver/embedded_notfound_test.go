package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A ?embedded request for a file that is not in the embedded FS must answer
// 404. It used to log a 404 but write nothing, so the client got an empty 200.
func TestEmbeddedMissingFileReturns404(t *testing.T) {
	fs, cleanup := newTestFileServer(t, t.TempDir())
	defer cleanup()

	for _, target := range []string{"/nonexistent.txt?embedded", "/?embedded"} {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		w := httptest.NewRecorder()
		if !fs.earlyBreakParameters(w, r) {
			t.Fatalf("%s: request was not handled", target)
		}
		if w.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d, want %d", target, w.Code, http.StatusNotFound)
		}
	}
}
