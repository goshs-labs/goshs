package sanity

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"goshs.de/goshs/v2/options"
)

// GHSA-wgcq-p53h-vqxm / GHSA-87hr-p7g9-523r: goshs must not start when it
// would serve its own TLS private key, certificate or log file (which records
// captured hashes) from the webroot.
func TestFurtherProcessing_RefusesSecretsInWebroot(t *testing.T) {
	webroot := t.TempDir()
	outside := t.TempDir()
	cases := []struct {
		name string
		set  func(o *options.Options, p string)
	}{
		{"key", func(o *options.Options, p string) { o.MyKey = p }},
		{"cert", func(o *options.Options, p string) { o.MyCert = p }},
		{"p12", func(o *options.Options, p string) { o.MyP12 = p }},
		{"output", func(o *options.Options, p string) { o.Output = p }},
		{"ftp-host-key", func(o *options.Options, p string) { o.FTPHostKeyFile = p }}, // GHSA-m7cv-3537-fq64
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			opts := &options.Options{Webroot: webroot}
			c.set(opts, filepath.Join(webroot, "sub", c.name))
			_, err := FurtherProcessing(opts)
			require.Error(t, err)
			require.Contains(t, err.Error(), "inside the webroot")

			opts = &options.Options{Webroot: webroot}
			c.set(opts, filepath.Join(outside, c.name))
			_, err = FurtherProcessing(opts)
			require.NoError(t, err)
		})
	}
}

// A relative -o resolves against the working directory, the default webroot.
func TestFurtherProcessing_RefusesRelativeOutputInCwdWebroot(t *testing.T) {
	webroot := t.TempDir()
	cwd, _ := os.Getwd()
	require.NoError(t, os.Chdir(webroot))
	defer os.Chdir(cwd)

	_, err := FurtherProcessing(&options.Options{Webroot: webroot, Output: "goshs.log"})
	require.Error(t, err)
}

// A symlink into the webroot is still inside it.
func TestPathInside_ResolvesSymlinks(t *testing.T) {
	webroot := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(webroot, link); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	require.True(t, pathInside(webroot, filepath.Join(link, "key")))
	require.False(t, pathInside(webroot, filepath.Join(filepath.Dir(link), "key")))
	require.False(t, pathInside(webroot, webroot+"-sibling/key"))
}

// Nothing serves the webroot, so nothing to protect (e.g. --no-http -dns).
func TestFurtherProcessing_SecretsInWebrootAllowedWhenNotServed(t *testing.T) {
	webroot := t.TempDir()
	_, err := FurtherProcessing(&options.Options{Webroot: webroot, NoHTTP: true, DNS: true, MyKey: filepath.Join(webroot, "key")})
	require.NoError(t, err)
}
