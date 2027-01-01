//go:build unix

package httpserver

import (
	"os"
	"syscall"
)

// copyOwner gives f the owner and group from info, as far as goshs is allowed
// to. Without root it can still set a group it is a member of.
func copyOwner(f *os.File, info os.FileInfo) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := f.Chown(int(st.Uid), int(st.Gid)); err != nil {
			_ = f.Chown(-1, int(st.Gid))
		}
	}
}
