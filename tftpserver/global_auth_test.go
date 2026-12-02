package tftpserver

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"goshs.de/goshs/v2/options"
)

// Regression tests for GHSA-826r-wj9m-pgcv: with global auth (-b / -ca) the
// TFTP server still served and accepted writes to the webroot anonymously.

func TestGlobalAuthDeniesRRQAndWRQ(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "secret.txt"), []byte("operator secret"), 0644))
	port := startServer(t, &TFTPServer{Root: root, UploadRoot: root, Whitelist: allowAll(t), GlobalAuth: true})

	for _, req := range [][]byte{rrq("secret.txt"), wrq("secret.txt"), wrq("x.html")} {
		c := newClient(t, port)
		c.send(t, req)
		pkt := c.recv(t)
		require.Equal(t, uint16(opERROR), binary.BigEndian.Uint16(pkt[:2]))
		require.Equal(t, uint16(errAccessViolation), binary.BigEndian.Uint16(pkt[2:4]))
	}
	got, err := os.ReadFile(filepath.Join(root, "secret.txt"))
	require.NoError(t, err)
	require.Equal(t, "operator secret", string(got))
	_, err = os.Stat(filepath.Join(root, "x.html"))
	require.True(t, os.IsNotExist(err))
}

func TestNewTFTPServerGlobalAuth(t *testing.T) {
	require.False(t, NewTFTPServer(&options.Options{}, nil, nil).GlobalAuth)
	require.True(t, NewTFTPServer(&options.Options{BasicAuth: "op:pass"}, nil, nil).GlobalAuth)
	require.True(t, NewTFTPServer(&options.Options{CertAuth: "ca.pem"}, nil, nil).GlobalAuth)
}
