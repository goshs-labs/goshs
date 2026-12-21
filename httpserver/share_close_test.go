//go:build darwin || linux

package httpserver

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"
	"time"
)

func TestShareHandlerClosesFile(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "shared.txt"), []byte("shared"), 0600); err != nil {
		t.Fatal(err)
	}
	fs, cleanup := newTestFileServer(t, root)
	defer cleanup()
	fs.SharedLinks["token"] = SharedLink{
		FilePath: "shared.txt", Expires: time.Now().Add(time.Hour), DownloadLimit: -1,
	}

	// Keep unreachable *os.File values from being closed by their finalizers.
	runtime.GC()
	previousGC := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(previousGC)
	before, err := openDescriptorCount()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		w := httptest.NewRecorder()
		fs.ShareHandler(w, httptest.NewRequest(http.MethodGet, "/?token=token", nil))
		if w.Code != http.StatusOK || w.Body.String() != "shared" {
			t.Fatalf("request %d: status=%d body=%q", i, w.Code, w.Body.String())
		}
	}
	after, err := openDescriptorCount()
	if err != nil {
		t.Fatal(err)
	}
	if after-before >= 12 {
		t.Fatalf("open descriptors before=%d after=%d", before, after)
	}
}

func openDescriptorCount() (int, error) {
	dir, err := os.Open("/dev/fd")
	if err != nil {
		return 0, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	return len(names), err
}
