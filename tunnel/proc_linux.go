package tunnel

import (
	"os/exec"
	"syscall"
)

// setChildAttrs makes the kernel kill cloudflared if goshs dies without a
// graceful shutdown (e.g. logger.Fatalf), so no orphaned tunnel keeps
// exposing the port.
func setChildAttrs(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
