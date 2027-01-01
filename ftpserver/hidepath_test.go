package ftpserver

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// --hide-webroot: no FTP reply may contain the webroot.
func TestFTP_HideWebroot(t *testing.T) {
	const hidden = "zq-hidden-root"
	run := func(hide bool) (found []string) {
		root := filepath.Join(t.TempDir(), hidden)
		require.NoError(t, os.MkdirAll(filepath.Join(root, "full"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, "a.txt"), []byte("x"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(root, "full", "b"), []byte("x"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(root, "locked"), []byte("x"), 0o000))
		c := dialTestFTP(t, &FTPServer{Root: root, HideWebroot: hide})
		for _, cmd := range []string{
			"PWD", "CWD nope", "CWD a.txt", "MLST /", "MLST nope", "STAT /", "STAT nope", "SIZE nope", "MDTM nope",
			"MKD a.txt", "MKD no/dir", "RMD nope", "RMD full", "DELE nope", "DELE full", "RNFR nope", "RNFR a.txt", "RNTO no/dir",
			"SITE CHMOD 644 nope", "SITE MKDIR a.txt/x", "SITE RMDIR nope", "SITE SYMLINK a b", "MFMT 20200101000000 nope",
			"HASH nope", "AVBL", "AUTH TLS", "NOOP",
		} {
			if _, msg := c.cmd("%s", cmd); strings.Contains(msg, hidden) {
				found = append(found, cmd)
			}
		}
		for _, cmd := range []string{"RETR nope", "RETR locked", "RETR full", "STOR no/dir", "STOR full", "LIST nope", "MLSD nope", "NLST nope"} {
			_, addr := c.cmd("EPSV")
			m := regexp.MustCompile(`\|(\d+)\|\)`).FindStringSubmatch(addr)
			require.NotNil(t, m, addr)
			dc, err := net.DialTimeout("tcp", "127.0.0.1:"+m[1], 5*time.Second)
			require.NoError(t, err)
			code, msg := c.cmd("%s", cmd)
			_ = dc.(*net.TCPConn).CloseWrite()
			if code < 200 { // transfer started, the outcome follows
				_, final := c.reply()
				msg += final
			}
			_ = dc.Close()
			if strings.Contains(msg, hidden) {
				found = append(found, cmd)
			}
		}
		return found
	}
	require.NotEmpty(t, run(false), "the replies leak without the flag")
	require.Empty(t, run(true))
}

func TestFTP_HideWebroot_TransfersWork(t *testing.T) {
	root := t.TempDir()
	c := dialTestFTP(t, &FTPServer{Root: root, HideWebroot: true})
	require.Equal(t, 226, c.stor("new.txt", []byte("hello"), 0))
	got, err := os.ReadFile(filepath.Join(root, "new.txt"))
	require.NoError(t, err)
	require.Equal(t, "hello", string(got))
}
