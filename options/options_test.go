package options

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckLeftoverArgs(t *testing.T) {
	require.NoError(t, checkLeftoverArgs(nil))
	// "-o -b user:pass -c": -o takes "-b" and parsing stops at the credentials.
	require.ErrorContains(t, checkLeftoverArgs([]string{"user:pass", "-c"}), "unexpected argument")
}
