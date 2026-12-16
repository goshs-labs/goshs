package smbserver

import (
	"net"
	"path/filepath"
	"testing"

	"github.com/hirochachacha/go-smb2"
	"github.com/stretchr/testify/require"
)

// Regression tests for GHSA-826r-wj9m-pgcv: with certificate auth (-ca) and no
// -b, SMB fell back to open mode and accepted any NTLM credentials.

func startGlobalAuthSMB(t *testing.T) *SMBServer {
	t.Helper()
	s := &SMBServer{
		IP:         "127.0.0.1",
		Port:       0,
		Root:       t.TempDir(),
		ShareName:  "goshs",
		ServerName: "GOSHS",
		GlobalAuth: true,
	}
	require.NoError(t, s.Bind())
	go s.Start()
	t.Cleanup(func() { s.ln.Close() })
	return s
}

func TestSMBGlobalAuth_AnyCredentialsRefused(t *testing.T) {
	s := startGlobalAuthSMB(t)
	for _, cred := range []struct{ user, pass string }{{"whoever", "anything"}, {"", ""}, {"guest", ""}} {
		c, err := net.Dial("tcp", s.ln.Addr().String())
		require.NoError(t, err)
		d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: cred.user, Password: cred.pass}}
		sess, err := d.Dial(c)
		if err == nil {
			_, err = sess.Mount("goshs")
			_ = sess.Logoff()
		}
		c.Close()
		require.Error(t, err, "login %q must be refused under global auth", cred.user)
	}
	require.Empty(t, authedSessionIDs(s))
}

func TestSMBGlobalAuth_RealCredentialsStillWork(t *testing.T) {
	s := startGlobalAuthSMB(t)
	s.Username, s.Password = "admin", "S3cretPass"
	c, err := net.Dial("tcp", s.ln.Addr().String())
	require.NoError(t, err)
	defer c.Close()
	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: "admin", Password: "S3cretPass"}}
	sess, err := d.Dial(c)
	require.NoError(t, err)
	share, err := sess.Mount("goshs")
	require.NoError(t, err)
	_, err = share.ReadDir(".")
	require.NoError(t, err)
	share.Umount()
}

func TestSMBAuthRequired(t *testing.T) {
	require.False(t, (&SMBServer{}).authRequired(), "open mode without any auth")
	require.True(t, (&SMBServer{GlobalAuth: true}).authRequired())
	require.True(t, (&SMBServer{Username: "u"}).authRequired())
}

// "-d /": the escape check used to demand a "//" prefix and refused every path.
func TestSafePath_FilesystemRoot(t *testing.T) {
	s := &SMBServer{}
	abs, err := s.safePath("/", `etc\passwd`)
	require.NoError(t, err)
	require.Equal(t, filepath.Join("/", "etc", "passwd"), abs)

	abs, err = s.safePath("/", "")
	require.NoError(t, err)
	require.Equal(t, "/", abs)
}
