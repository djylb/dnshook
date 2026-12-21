//go:build unix

package dnshook

import (
	"os/exec"
	"syscall"
)

// runGroup runs the hook in its own process group and kills the whole
// group on timeout. A wrapper may exit before its workers, so also clean up
// the group when Wait finishes (including an I/O WaitDelay expiry).
func runGroup(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	err := cmd.Start()
	if err == nil {
		err = cmd.Wait()
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	return err //nolint:wrapcheck // The original error becomes the redacted command output.
}
