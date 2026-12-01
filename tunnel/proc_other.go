//go:build !linux

package tunnel

import "os/exec"

// setChildAttrs is a no-op off Linux; the child is stopped via its context.
func setChildAttrs(cmd *exec.Cmd) {}
