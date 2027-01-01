package sftpserver

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/require"
)

func sftpClient(t *testing.T, root string, hide bool) *sftp.Client {
	t.Helper()
	s := testSFTPServer(root)
	s.HideWebroot = hide
	a, b := net.Pipe()
	srv := s.requestServer(a, (&DefaultHandler{Root: root, ClientIP: "127.0.0.1", SFTPServer: s}).GetHandler())
	go func() { _ = srv.Serve() }()
	c, err := sftp.NewClientPipe(b, b)
	require.NoError(t, err)
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return c
}

func TestSFTP_HideWebroot(t *testing.T) {
	const hidden = "zq-hidden-root"
	root := filepath.Join(t.TempDir(), hidden)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0o644))

	run := func(c *sftp.Client) (found []string) {
		check := func(name, out string, err error) {
			if err != nil {
				out += err.Error()
			}
			if strings.Contains(out, hidden) {
				found = append(found, name)
			}
		}
		wd, err := c.Getwd()
		check("pwd", wd, err)
		rp, err := c.RealPath("sub")
		check("realpath", rp, err)
		_, err = c.Stat("nope")
		check("stat", "", err)
		_, err = c.Open("nope")
		check("open", "", err)
		if d, err := c.Open("sub"); err == nil {
			_, err = d.Read(make([]byte, 1))
			check("read dir", "", err)
			_ = d.Close()
		}
		_, err = c.Create("no/dir")
		check("create", "", err)
		_, err = c.ReadDir("a.txt")
		check("list file", "", err)
		ln, err := c.ReadLink("a.txt")
		check("readlink", ln, err)
		check("mkdir", "", c.Mkdir("a.txt"))
		check("remove", "", c.Remove("nope"))
		check("rename", "", c.Rename("nope", "no/dir"))
		check("chmod", "", c.Chmod("nope", 0o644))
		_, err = c.StatVFS("/")
		check("statvfs", "", err)
		return found
	}
	require.Contains(t, run(sftpClient(t, root, false)), "pwd", "pwd leaks without the flag")
	c := sftpClient(t, root, true)
	require.Empty(t, run(c))

	// Sending the right webroot must not confirm the guess.
	_, err := c.Stat(root + "/a.txt")
	require.ErrorIs(t, err, os.ErrNotExist)

	// Ordinary use still works.
	wd, err := c.Getwd()
	require.NoError(t, err)
	require.Equal(t, "/", wd)
	f, err := c.Open("/a.txt")
	require.NoError(t, err)
	b, err := io.ReadAll(f)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	require.Equal(t, "hello", string(b))
	w, err := c.Create("sub/new.txt")
	require.NoError(t, err)
	_, err = w.Write([]byte("data"))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.NoError(t, c.Rename("sub/new.txt", "moved.txt"))
	require.FileExists(t, filepath.Join(root, "moved.txt"))
	infos, err := c.ReadDir("/")
	require.NoError(t, err)
	require.Len(t, infos, 3)
}
