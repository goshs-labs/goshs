package ftpserver

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// With -s -ss, ftpserverlib calls GetTLSConfig on every FEAT and AUTH, before
// login. The self-signed certificate must be generated once per server, not on
// every call (each ca.Setup() generates two RSA-4096 keys).
func TestGetTLSConfig_SelfSignedGeneratedOnce(t *testing.T) {
	d := &mainDriver{srv: &FTPServer{SSL: true, SelfSigned: true}}

	first, err := d.GetTLSConfig()
	require.NoError(t, err)
	require.NotNil(t, first)
	require.NotEmpty(t, first.Certificates)

	for i := 0; i < 3; i++ {
		again, err := d.GetTLSConfig()
		require.NoError(t, err)
		require.Same(t, first, again, "self-signed TLS config was regenerated on call %d", i+2)
	}
}

func TestGetTLSConfig_NoSSL(t *testing.T) {
	d := &mainDriver{srv: &FTPServer{}}
	cfg, err := d.GetTLSConfig()
	require.Error(t, err)
	require.Nil(t, cfg)
}
