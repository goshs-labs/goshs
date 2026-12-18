package httpserver

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"goshs.de/goshs/v2/options"
)

// searchTreeFixture builds a webroot exercising every rule the recursive
// search must honour. Every file name contains "findme".
func searchTreeFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	write("findme-public.txt", "pub")
	write("sub/deep/FindMe-Deep.txt", "deep")

	// Auth-protected subtree.
	hash, err := bcrypt.GenerateFromPassword([]byte("pass"), bcrypt.MinCost)
	require.NoError(t, err)
	write("protected/findme-secret.txt", "secret")
	write("protected/.goshs", fmt.Sprintf(`{"auth":"user:%s"}`, hash))

	// Block list: a file and a "name/" folder (case-variant spelling).
	write("blockedparent/.goshs", `{"block":["findme-blocked.txt","HIDDENDIR/"]}`)
	write("blockedparent/findme-blocked.txt", "blocked")
	write("blockedparent/hiddendir/findme-inside.txt", "inside")
	write("blockedparent/findme-visible.txt", "visible")

	// Chat sink.
	write(".goshs-chat/findme-chat.txt", "chat")

	// Symlink to a directory outside the webroot: must not be followed.
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "findme-outside.txt"), []byte("x"), 0o644))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "findme-link")))
	return root
}

func doSearch(t *testing.T, base, target string, auth ...string) (int, searchResponse) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+target, nil)
	require.NoError(t, err)
	if len(auth) == 2 {
		req.SetBasicAuth(auth[0], auth[1])
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var sr searchResponse
	if resp.StatusCode == http.StatusOK {
		require.Equal(t, "application/json", resp.Header.Get("Content-Type"))
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&sr))
	}
	return resp.StatusCode, sr
}

func searchPaths(sr searchResponse) []string {
	out := make([]string, 0, len(sr.Results))
	for _, r := range sr.Results {
		out = append(out, r.Path)
	}
	return out
}

func TestSearch_RecursiveHonoursACL(t *testing.T) {
	_, base := startGateServer(t, searchTreeFixture(t), &options.Options{}, nil)

	status, sr := doSearch(t, base, "/?search=findme")
	require.Equal(t, http.StatusOK, status)
	paths := searchPaths(sr)

	require.Contains(t, paths, "/findme-public.txt")
	require.Contains(t, paths, "/sub/deep/FindMe-Deep.txt", "match must be case-insensitive and recursive")
	require.Contains(t, paths, "/blockedparent/findme-visible.txt")
	require.Contains(t, paths, "/findme-link", "symlink itself is listed like in the directory listing")

	require.NotContains(t, paths, "/protected/findme-secret.txt", "auth-protected subtree leaked without credentials")
	require.NotContains(t, paths, "/blockedparent/findme-blocked.txt", "block-listed file leaked")
	require.NotContains(t, paths, "/blockedparent/hiddendir/findme-inside.txt", `"name/" blocked folder was descended into`)
	require.NotContains(t, paths, "/.goshs-chat/findme-chat.txt", "chat sink leaked")
	require.NotContains(t, paths, "/findme-link/findme-outside.txt", "symlink was followed out of the webroot")
	require.False(t, sr.Truncated)

	for _, r := range sr.Results {
		if r.Path == "/findme-public.txt" {
			require.Equal(t, "findme-public.txt", r.Name)
			require.False(t, r.IsDir)
			require.EqualValues(t, 3, r.Size)
			require.NotZero(t, r.LastModified)
		}
		if r.Path == "/findme-link" {
			require.True(t, r.IsSymlink)
		}
	}
}

func TestSearch_WithCredentialsIncludesProtected(t *testing.T) {
	_, base := startGateServer(t, searchTreeFixture(t), &options.Options{}, nil)
	status, sr := doSearch(t, base, "/?search=findme", "user", "pass")
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, searchPaths(sr), "/protected/findme-secret.txt")

	status, sr = doSearch(t, base, "/?search=findme", "user", "wrong")
	require.Equal(t, http.StatusOK, status)
	require.NotContains(t, searchPaths(sr), "/protected/findme-secret.txt")
}

// A protected directory's own name is visible in its parent's listing, so it
// may match — but nothing below it.
func TestSearch_ProtectedDirNameOnly(t *testing.T) {
	_, base := startGateServer(t, searchTreeFixture(t), &options.Options{}, nil)
	status, sr := doSearch(t, base, "/?search=protect")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, []string{"/protected"}, searchPaths(sr))
	require.True(t, sr.Results[0].IsDir)
}

func TestSearch_NeverRevealsGoshsFiles(t *testing.T) {
	_, base := startGateServer(t, searchTreeFixture(t), &options.Options{}, nil)
	status, sr := doSearch(t, base, "/?search=goshs", "user", "pass")
	require.Equal(t, http.StatusOK, status)
	require.Empty(t, sr.Results, "found %v", searchPaths(sr))
}

// The blocked folder itself must not match either.
func TestSearch_BlockedFolderNameHidden(t *testing.T) {
	_, base := startGateServer(t, searchTreeFixture(t), &options.Options{}, nil)
	status, sr := doSearch(t, base, "/?search=hiddendir")
	require.Equal(t, http.StatusOK, status)
	require.Empty(t, sr.Results)
}

// The search always starts at the webroot, whatever the request path.
func TestSearch_AlwaysFromRoot(t *testing.T) {
	_, base := startGateServer(t, searchTreeFixture(t), &options.Options{}, nil)
	status, sr := doSearch(t, base, "/sub/deep/?search=findme-public")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, []string{"/findme-public.txt"}, searchPaths(sr))
}

func TestSearch_RootACLEnforced(t *testing.T) {
	root := searchTreeFixture(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("rootpass"), bcrypt.MinCost)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, ".goshs"), fmt.Appendf(nil, `{"auth":"admin:%s"}`, hash), 0o644))
	_, base := startGateServer(t, root, &options.Options{}, nil)

	status, _ := doSearch(t, base, "/?search=findme")
	require.Equal(t, http.StatusUnauthorized, status)

	status, sr := doSearch(t, base, "/?search=findme", "admin", "rootpass")
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, searchPaths(sr), "/findme-public.txt")
}

// applyCustomAuth answers the request itself when the webroot ACL is not
// satisfied, so the search handler must only return. Answering a second time
// sent the error page twice in one body and logged the request twice.
func TestSearch_UnauthorizedSingleResponse(t *testing.T) {
	root := searchTreeFixture(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("rootpass"), bcrypt.MinCost)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, ".goshs"), fmt.Appendf(nil, `{"auth":"admin:%s"}`, hash), 0o644))
	_, base := startGateServer(t, root, &options.Options{}, nil)

	resp, err := http.Get(base + "/?search=findme")
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Equal(t, `Basic realm="Filebased Restricted"`, resp.Header.Get("WWW-Authenticate"))
	require.Equal(t, 1, strings.Count(string(body), "</html>"), "error page rendered more than once")
}

func TestSearch_TermTooShort(t *testing.T) {
	_, base := startGateServer(t, searchTreeFixture(t), &options.Options{}, nil)
	for _, q := range []string{"", "a", "%20%20x%20"} {
		status, _ := doSearch(t, base, "/?search="+q)
		require.Equal(t, http.StatusBadRequest, status, "term %q", q)
	}
}

func TestSearch_ResultsCapped(t *testing.T) {
	root := t.TempDir()
	for i := range searchMaxResults + 10 {
		require.NoError(t, os.WriteFile(filepath.Join(root, fmt.Sprintf("hit-%04d.txt", i)), nil, 0o644))
	}
	_, base := startGateServer(t, root, &options.Options{}, nil)
	status, sr := doSearch(t, base, "/?search=hit")
	require.Equal(t, http.StatusOK, status)
	require.Len(t, sr.Results, searchMaxResults)
	require.True(t, sr.Truncated)
}

func TestSearch_ModeGates(t *testing.T) {
	root := searchTreeFixture(t)

	_, base := startGateServer(t, root, &options.Options{}, func(fs *FileServer) { fs.Silent = true })
	status, _ := doSearch(t, base, "/?search=findme")
	require.Equal(t, http.StatusNotFound, status, "--silent must withhold the search")

	_, base = startGateServer(t, root, &options.Options{}, func(fs *FileServer) { fs.Invisible = true })
	_, answered := rawGet(t, base, http.MethodGet, "/?search=findme")
	require.False(t, answered, "--invisible must drop the connection")

	_, base = startGateServer(t, root, &options.Options{}, func(fs *FileServer) { fs.UploadOnly = true })
	status, _ = doSearch(t, base, "/?search=findme")
	require.Equal(t, http.StatusForbidden, status, "--upload-only must refuse the search")

	_, base = startGateServer(t, root, &options.Options{}, nil)
	status, _ = doSearch(t, base, "/?search=findme&token=abc")
	require.Equal(t, http.StatusForbidden, status, "share tokens must not grant search")
}
