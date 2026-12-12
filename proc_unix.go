//go:build unix

package dnshook

import (
	"os/exec"
	"syscall"
)

// runGroup runs the hook in its own process group and kills the whole
// group on timeout, so children of a shell script go too.
func runGroup(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	return cmd.Run() //nolint:wrapcheck // The original start error becomes the redacted command output.
}
