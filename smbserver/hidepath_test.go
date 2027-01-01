package smbserver

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The share root's own name is the webroot folder's name.
func TestHandleName_HideWebroot(t *testing.T) {
	root := t.TempDir()
	s := &SMBServer{Root: root}
	require.Equal(t, filepath.Base(root), s.handleName(&smbHandle{Path: root}))
	s.HideWebroot = true
	require.Equal(t, `\`, s.handleName(&smbHandle{Path: root}))
	require.Equal(t, "a.txt", s.handleName(&smbHandle{Path: filepath.Join(root, "a.txt")}))
}
