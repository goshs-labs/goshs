//go:build unix

package httpserver

import (
	"os"
	"syscall"
)

// copyOwner gives f the owner and group from info. Only root can change the
// owner, so errors are ignored.
func copyOwner(f *os.File, info os.FileInfo) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		_ = f.Chown(int(st.Uid), int(st.Gid))
	}
}
