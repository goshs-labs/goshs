package utils

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHidePaths(t *testing.T) {
	dir := t.TempDir()
	_, missing := os.Open(filepath.Join(dir, "nope"))
	link := os.Rename(filepath.Join(dir, "nope"), filepath.Join(dir, "x"))
	_, notDir := os.ReadDir(os.Args[0])

	for _, err := range []error{missing, link, notDir, fmt.Errorf("chmod failed %w", missing), errors.New("bad " + dir)} {
		got := HidePaths(err)
		require.Error(t, got)
		require.NotContains(t, got.Error(), dir)
		require.False(t, MentionsPath(got.Error()), got.Error())
	}
	require.True(t, os.IsNotExist(HidePaths(missing)))
	require.True(t, os.IsNotExist(HidePaths(link)))

	// Errors callers compare by identity, and plain messages, are kept.
	require.NoError(t, HidePaths(nil))
	require.Equal(t, io.EOF, HidePaths(io.EOF))
	plain := errors.New("not allowed due to 'no delete' / 'upload only' option")
	require.Equal(t, plain, HidePaths(plain))
}
