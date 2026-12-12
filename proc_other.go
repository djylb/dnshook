//go:build !unix && !windows

package dnshook

import "os/exec"

// runGroup keeps exec's default (kill the process) where there are no
// process groups.
func runGroup(cmd *exec.Cmd) error {
	return cmd.Run() //nolint:wrapcheck // The original start error becomes the redacted command output.
}
