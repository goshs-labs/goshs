package httpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"goshs.de/goshs/v2/catcher"
	"goshs.de/goshs/v2/options"
)

// Regression tests for the route gates added for GHSA-4rm2-5fhf-r98h (catcher
// API without --catcher), GHSA-pvvr-rgjr-rv9r / GHSA-8g3f-7c79-j6xg (?ws feed
// under --invisible / --silent), GHSA-8mj6-8x47-4hpj (?bulk under --silent) and
// GHSA-xf2q-x272-c5xc (?chatUpload skipping the .goshs ACL). They run a real
// server so invisible-mode connection drops and websocket upgrades are real.

func startGateServer(t *testing.T, root string, opts *options.Options, tweak func(*FileServer)) (*FileServer, string) {
	t.Helper()
	fs, _ := newTestFileServer(t, root)
	fs.Options = opts
	fs.CatcherMgr = catcher.NewManager(fs.Hub)
	if tweak != nil {
		tweak(fs)
	}
	mux := NewCustomMux()
	_ = fs.SetupMux(mux, modeWeb)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return fs, srv.URL
}

// rawGet sends a bare request and reports whether the server answered at all.
// An --invisible server must close the connection without any response.
func rawGet(t *testing.T, base, method, target string) (status int, answered bool) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\n\r\n", method, target, strings.TrimPrefix(base, "http://"))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, false
	}
	resp.Body.Close()
	return resp.StatusCode, true
}

func dialWS(base, path string) (*websocket.Conn, *http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return websocket.Dial(ctx, strings.Replace(base, "http", "ws", 1)+path, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{base}},
	})
}

// ─── GHSA-4rm2-5fhf-r98h: catcher API without --catcher ──────────────────────

// A shell caught via the TUI SHELLS pane (same manager, no --catcher) must not
// be listable, attachable or killable from the web, and no new listener may be
// opened.
func TestCatcherAPI_DisabledWithoutCatcherFlag(t *testing.T) {
	fs, base := startGateServer(t, t.TempDir(), &options.Options{}, nil)

	// The operator catches a shell in the TUI.
	li, err := fs.CatcherMgr.StartListener("127.0.0.1", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = fs.CatcherMgr.StopListener(li.ID) })
	victim, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", li.Port))
	require.NoError(t, err)
	defer victim.Close()
	var sessionID string
	require.Eventually(t, func() bool {
		for _, l := range fs.CatcherMgr.GetListeners() {
			for _, s := range l.Sessions {
				sessionID = s.ID
			}
		}
		return sessionID != ""
	}, 5*time.Second, 20*time.Millisecond)

	resp, err := http.Get(base + "/?catcher-api=list")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.NotContains(t, string(body), sessionID)

	conn, _, err := dialWS(base, "/?catcher-ws&session="+sessionID)
	if conn != nil {
		conn.CloseNow()
	}
	require.Error(t, err, "anonymous client attached to a TUI-caught shell")

	resp, err = http.Post(base+"/?catcher-api=start", "application/json", strings.NewReader(`{"ip":"127.0.0.1","port":0}`))
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.Len(t, fs.CatcherMgr.GetListeners(), 1, "anonymous client opened a listener")

	status, answered := rawGet(t, base, http.MethodDelete, "/?catcher-api=kill-session&id="+sessionID)
	require.True(t, answered)
	require.Equal(t, http.StatusNotFound, status)
	require.NotNil(t, fs.CatcherMgr.GetSession(sessionID), "anonymous client killed the session")
}

func TestCatcherAPI_InvisibleDropsConnection(t *testing.T) {
	_, base := startGateServer(t, t.TempDir(), &options.Options{Catcher: true}, func(fs *FileServer) { fs.Invisible = true })
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		_, answered := rawGet(t, base, m, "/?catcher-api=list")
		require.False(t, answered, "%s ?catcher-api answered under --invisible", m)
	}
}

// With --catcher (which sanity.Check only allows behind TLS + auth) the API works.
func TestCatcherAPI_EnabledWithCatcherFlag(t *testing.T) {
	_, base := startGateServer(t, t.TempDir(), &options.Options{Catcher: true}, nil)
	resp, err := http.Get(base + "/?catcher-api=list")
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

// ─── GHSA-pvvr-rgjr-rv9r / GHSA-8g3f-7c79-j6xg: ?ws feed ─────────────────────

func TestWS_InvisibleDropsConnection(t *testing.T) {
	_, base := startGateServer(t, t.TempDir(), &options.Options{}, func(fs *FileServer) { fs.Invisible = true })
	conn, _, err := dialWS(base, "/?ws")
	if conn != nil {
		conn.CloseNow()
	}
	require.Error(t, err, "?ws upgraded under --invisible")
	_, answered := rawGet(t, base, http.MethodGet, "/?ws")
	require.False(t, answered, "?ws answered (fingerprint) under --invisible")
}

func TestWS_SilentRefused(t *testing.T) {
	_, base := startGateServer(t, t.TempDir(), &options.Options{}, func(fs *FileServer) { fs.Silent = true })
	conn, resp, err := dialWS(base, "/?ws")
	if conn != nil {
		conn.CloseNow()
	}
	require.Error(t, err, "?ws upgraded under --silent")
	require.NotNil(t, resp)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// The documented `-I -c` use (auth + TLS, commands over ?ws) keeps working:
// with global auth the socket is only reachable with credentials.
func TestWS_InvisibleWithAuthStillUpgrades(t *testing.T) {
	_, base := startGateServer(t, t.TempDir(), &options.Options{}, func(fs *FileServer) {
		fs.Invisible = true
		fs.User, fs.Pass = "user", "pass"
	})
	_, answered := rawGet(t, base, http.MethodGet, "/?ws")
	require.False(t, answered, "unauthenticated ?ws answered under --invisible -b")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := http.Header{"Origin": []string{base}}
	h.Set("Authorization", "Basic dXNlcjpwYXNz")
	conn, _, err := websocket.Dial(ctx, strings.Replace(base, "http", "ws", 1)+"/?ws", &websocket.DialOptions{HTTPHeader: h})
	require.NoError(t, err)
	conn.CloseNow()
}

func TestWS_DefaultModeStillUpgrades(t *testing.T) {
	_, base := startGateServer(t, t.TempDir(), &options.Options{}, nil)
	conn, _, err := dialWS(base, "/?ws")
	require.NoError(t, err)
	conn.CloseNow()
}

// SMTP is off under --invisible; ?smtp must not answer with a 404 fingerprint.
func TestSMTPAttachment_InvisibleDropsConnection(t *testing.T) {
	_, base := startGateServer(t, t.TempDir(), &options.Options{}, func(fs *FileServer) { fs.Invisible = true })
	_, answered := rawGet(t, base, http.MethodGet, "/?smtp&id=x")
	require.False(t, answered)
}

// ─── GHSA-8mj6-8x47-4hpj: ?bulk under --silent ───────────────────────────────

func TestBulk_SilentRefused(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "hidden-2b9f"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "hidden-2b9f", "q3.txt"), []byte("CONFIDENTIAL"), 0o644))

	_, base := startGateServer(t, root, &options.Options{}, func(fs *FileServer) { fs.Silent = true })
	resp, err := http.Get(base + "/?bulk&file=/")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.NotContains(t, string(body), "hidden-2b9f")
	require.NotContains(t, string(body), "CONFIDENTIAL")

	// Exact-path downloads keep working in silent mode.
	resp, err = http.Get(base + "/hidden-2b9f/q3.txt")
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

// ─── GHSA-xf2q-x272-c5xc: ?chatUpload / ?chatDown and the .goshs ACL ─────────

func protectedWebroot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	hash, err := bcrypt.GenerateFromPassword([]byte("pass"), bcrypt.MinCost)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, ".goshs"), []byte(fmt.Sprintf(`{"auth":"user:%s"}`, hash)), 0o644))
	return root
}

func chatUploadReq(t *testing.T, base string, auth bool) *http.Request {
	t.Helper()
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		part, _ := mw.CreateFormFile("file", "planted.txt")
		_, _ = part.Write([]byte("planted by anonymous client"))
		_ = mw.Close()
		_ = pw.Close()
	}()
	r, err := http.NewRequest(http.MethodPost, base+"/?chatUpload", pr)
	require.NoError(t, err)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	if auth {
		r.SetBasicAuth("user", "pass")
	}
	return r
}

func TestChatUpload_HonoursWebrootACL(t *testing.T) {
	root := protectedWebroot(t)
	_, base := startGateServer(t, root, &options.Options{}, nil)

	resp, err := http.DefaultClient.Do(chatUploadReq(t, base, false))
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	_, err = os.Stat(filepath.Join(root, chatDirName))
	require.True(t, os.IsNotExist(err), "anonymous chat upload wrote into the protected webroot")

	resp, err = http.DefaultClient.Do(chatUploadReq(t, base, true))
	require.NoError(t, err)
	var out struct{ URL string }
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.True(t, strings.HasPrefix(out.URL, "/"+chatDirName+"/"))
}

func TestChatDown_HonoursWebrootACL(t *testing.T) {
	_, base := startGateServer(t, protectedWebroot(t), &options.Options{}, nil)

	resp, err := http.Get(base + "/?chatDown")
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	r, _ := http.NewRequest(http.MethodGet, base+"/?chatDown", nil)
	r.SetBasicAuth("user", "pass")
	resp, err = http.DefaultClient.Do(r)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

// ─── GHSA-4xq5-84mq-qmcg: ?ws and the .goshs ACL ─────────────────────────────

// With the webroot protected by a .goshs auth entry (no -b), the websocket
// (collaborator feed, chat, clear commands) must require the ACL credentials.
func TestWS_HonoursWebrootACL(t *testing.T) {
	_, base := startGateServer(t, protectedWebroot(t), &options.Options{}, nil)

	conn, resp, err := dialWS(base, "/?ws")
	if conn != nil {
		conn.CloseNow()
	}
	require.Error(t, err, "anonymous ?ws upgraded although the webroot is ACL-protected")
	require.NotNil(t, resp)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := http.Header{"Origin": []string{base}}
	h.Set("Authorization", "Basic dXNlcjpwYXNz")
	conn, _, err = websocket.Dial(ctx, strings.Replace(base, "http", "ws", 1)+"/?ws", &websocket.DialOptions{HTTPHeader: h})
	require.NoError(t, err)
	conn.CloseNow()
}

// --invisible must still drop the connection rather than answer 401.
func TestWS_InvisibleWithWebrootACLDropsConnection(t *testing.T) {
	_, base := startGateServer(t, protectedWebroot(t), &options.Options{}, func(fs *FileServer) { fs.Invisible = true })
	_, answered := rawGet(t, base, http.MethodGet, "/?ws")
	require.False(t, answered, "?ws answered (fingerprint) under --invisible with a webroot ACL")
}
