package smbserver

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/hirochachacha/go-smb2"
	"github.com/stretchr/testify/require"
	"goshs.de/goshs/v2/httpserver"
)

// Regression tests for GHSA-56r8-c6f2-jxhp: the global -ipw whitelist was never
// passed to SMB, so any host could read/write the webroot over SMB.

func startWhitelistSMB(t *testing.T, cidrs string) (*SMBServer, string) {
	t.Helper()
	wl, err := httpserver.NewIPWhitelist(cidrs, true, "")
	require.NoError(t, err)
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "secret.txt"), []byte("TOP-SECRET"), 0o644))
	s := &SMBServer{
		IP:         "127.0.0.1",
		Port:       0,
		Root:       root,
		ShareName:  "goshs",
		ServerName: "GOSHS",
		Whitelist:  wl,
	}
	require.NoError(t, s.Bind())
	go s.Start()
	t.Cleanup(func() { s.ln.Close() })
	return s, root
}

func smbOpenModeRead(addr string) ([]byte, error) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: "guest", Password: "anything"}}
	sess, err := d.Dial(c)
	if err != nil {
		return nil, err
	}
	defer sess.Logoff()
	share, err := sess.Mount("goshs")
	if err != nil {
		return nil, err
	}
	defer share.Umount()
	return share.ReadFile("secret.txt")
}

func TestSMBWhitelist_NonWhitelistedPeerRefused(t *testing.T) {
	s, root := startWhitelistSMB(t, "10.0.0.0/8") // loopback is not listed
	_, err := smbOpenModeRead(s.ln.Addr().String())
	require.Error(t, err, "non-whitelisted peer must not reach the share")

	// Writes must not land either.
	c, err := net.Dial("tcp", s.ln.Addr().String())
	require.NoError(t, err)
	defer c.Close()
	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: "guest", Password: "x"}}
	if sess, err := d.Dial(c); err == nil {
		if share, err := sess.Mount("goshs"); err == nil {
			_ = share.WriteFile("PROOF.txt", []byte("x"), 0o644)
		}
	}
	_, statErr := os.Stat(filepath.Join(root, "PROOF.txt"))
	require.True(t, os.IsNotExist(statErr))
}

func TestSMBWhitelist_WhitelistedPeerAllowed(t *testing.T) {
	s, _ := startWhitelistSMB(t, "127.0.0.1")
	data, err := smbOpenModeRead(s.ln.Addr().String())
	require.NoError(t, err)
	require.Equal(t, "TOP-SECRET", string(data))
}

func TestSMBAllowedPeer(t *testing.T) {
	addr := func(s string) net.Addr { a, _ := net.ResolveTCPAddr("tcp", s); return a }

	require.True(t, (&SMBServer{}).allowedPeer(addr("8.8.8.8:445")), "no whitelist → allow")
	disabled, _ := httpserver.NewIPWhitelist("", false, "")
	require.True(t, (&SMBServer{Whitelist: disabled}).allowedPeer(addr("8.8.8.8:445")))

	wl, err := httpserver.NewIPWhitelist("192.168.1.0/24,::1", true, "")
	require.NoError(t, err)
	s := &SMBServer{Whitelist: wl}
	require.True(t, s.allowedPeer(addr("192.168.1.5:50000")))
	require.True(t, s.allowedPeer(addr("[::1]:50000")))
	require.False(t, s.allowedPeer(addr("192.168.2.5:50000")))
	require.False(t, s.allowedPeer(addr("[::2]:50000")))
}
