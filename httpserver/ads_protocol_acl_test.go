package httpserver

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The credential-less protocols (SFTP, FTP, TFTP, SMB) reach the webroot
// through ProtocolACL.Allowed rather than sanitizePath, so the NTFS stream
// aliases refused for HTTP and WebDAV in GHSA-8cm9-r3wh-pf4x still addressed a
// blocked file and the .goshs config itself here.
func TestProtocolACL_RejectsStreamAliasesOnWindows(t *testing.T) {
	withStreamRejection(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("TOPSECRET"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "public.txt"), []byte("PUB"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".goshs"), []byte(`{"block":["secret.txt"]}`), 0644))

	p := NewProtocolACL(dir)
	require.False(t, p.Allowed(filepath.Join(dir, "secret.txt")), "canonical blocked name")
	for _, alias := range []string{
		"secret.txt::$DATA",
		"secret.txt:payload",
		"secret.txt:Zone.Identifier",
		".goshs::$DATA",
		".goshs:$DATA",
	} {
		require.False(t, p.Allowed(filepath.Join(dir, alias)), "stream alias %q", alias)
	}
	require.False(t, p.Allowed(filepath.Join(dir, "sub:x", "public.txt")), "stream alias on a parent segment")
	require.True(t, p.Allowed(filepath.Join(dir, "public.txt")), "unblocked file stays reachable")

	// A path the webroot-relative form cannot be computed for (a different
	// Windows volume in production) is denied rather than skipped.
	require.False(t, NewProtocolACL("relative-webroot").Allowed(filepath.Join(dir, "public.txt")),
		"unrelatable path denied")
}

// Off Windows a ':' is an ordinary file name character and must keep working,
// and the volume name of an absolute path must never count as a stream alias.
func TestProtocolACL_AllowsColonElsewhere(t *testing.T) {
	old := rejectStreamNames
	rejectStreamNames = false
	t.Cleanup(func() { rejectStreamNames = old })

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".goshs"), []byte(`{"block":["secret.txt"]}`), 0644))

	p := NewProtocolACL(dir)
	require.True(t, p.Allowed(filepath.Join(dir, "log-12:00.txt")))
	require.False(t, p.Allowed(filepath.Join(dir, "secret.txt")))
}
