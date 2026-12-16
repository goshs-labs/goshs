package httpserver

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"goshs.de/goshs/v2/options"
)

// bareBlockFixture builds a webroot whose .goshs blocks a folder and a file by
// their bare names, plus a trailing-dot alias of the blocked file.
func bareBlockFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	write(".goshs", `{"block":["hiddenfolder","secret.txt"]}`)
	write("hiddenfolder/inside.txt", "inside")
	write("secret.txt", "topsecret")
	write("visible.txt", "visible")
	// Trailing-dot alias of the blocked file, reproduced on Linux with a
	// symlink the same way the sendFile alias tests do.
	require.NoError(t, os.Symlink(filepath.Join(root, "secret.txt"), filepath.Join(root, "secret.txt.")))
	return root
}

func listingNames(t *testing.T, base, target string) []string {
	t.Helper()
	resp, err := http.Get(base + target)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var items []item
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&items))
	names := make([]string, 0, len(items))
	for _, i := range items {
		names = append(names, i.Name)
	}
	return names
}

// A bare block entry hides the folder on every protocol that filters through
// blockListedEntry, so the HTTP listing must hide it too.
func TestListing_BareBlockEntryHidesFolder(t *testing.T) {
	root := bareBlockFixture(t)
	_, base := startGateServer(t, root, &options.Options{}, nil)

	names := listingNames(t, base, "/?json")
	require.Contains(t, names, "visible.txt", "control: an unblocked file is listed")
	require.NotContains(t, names, "secret.txt", "control: a bare entry hides a file")
	require.NotContains(t, names, "hiddenfolder/", "bare block entry left the folder in the listing")

	p := NewProtocolACL(root)
	require.False(t, p.Allowed(filepath.Join(root, "hiddenfolder")), "control: the protocol ACL denies the folder")
	require.True(t, p.Allowed(filepath.Join(root, "visible.txt")), "control: the protocol ACL allows an unblocked file")
}

// A trailing-dot alias resolves to the blocked file, so the listing must
// normalize the name the way blockListed does (GHSA-wh5w-m4vw-7mjm).
func TestListing_BlockedAliasNotListed(t *testing.T) {
	root := bareBlockFixture(t)
	_, base := startGateServer(t, root, &options.Options{}, nil)

	names := listingNames(t, base, "/?json")
	require.Contains(t, names, "visible.txt", "control: an unblocked file is listed")
	require.NotContains(t, names, "secret.txt.", "trailing-dot alias of a blocked name left in the listing")
}

// Requesting the blocked folder directly must not list it either, which is the
// bypass the "name/" spelling is already guarded against.
func TestListing_BareBlockEntryRefusesFolderBrowse(t *testing.T) {
	root := bareBlockFixture(t)
	_, base := startGateServer(t, root, &options.Options{}, nil)

	resp, err := http.Get(base + "/hiddenfolder/?json")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode, "blocked folder was browsable by direct request")

	require.Contains(t, listingNames(t, base, "/?json"), "visible.txt", "control: the webroot still lists")
}

// The "name/" folder spelling keeps working.
func TestListing_SlashBlockEntryStillHidesFolder(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, ".goshs"), []byte(`{"block":["hiddenfolder/"]}`), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "hiddenfolder"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "visible.txt"), []byte("visible"), 0o644))
	_, base := startGateServer(t, root, &options.Options{}, nil)

	names := listingNames(t, base, "/?json")
	require.Contains(t, names, "visible.txt")
	require.NotContains(t, names, "hiddenfolder/")

	resp, err := http.Get(base + "/hiddenfolder/?json")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}
