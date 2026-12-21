//go:build unix

package dnshook

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// This helper models a wrapper that starts a worker and exits before the
// worker closes the inherited output pipe. Pipes, rather than sleeps, order
// the worker's readiness and its optional final write.
func TestReviewProcessHelper(t *testing.T) {
	t.Parallel()
	mode := os.Getenv("DNSHOOK_REVIEW_PROCESS")
	if mode == "" {
		return
	}
	life := os.NewFile(3, "life")
	control := os.NewFile(4, "control")
	if mode == "worker" {
		_, _ = life.WriteString("ready")
		ready := os.NewFile(5, "ready")
		_, _ = ready.WriteString("x")
		_ = ready.Close()
		var signal [1]byte
		if _, err := io.ReadFull(control, signal[:]); err == nil {
			_, _ = life.WriteString("completed after wrapper")
		}
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		os.Exit(2)
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		os.Exit(4)
	}
	worker := reviewProcessCommand(context.Background(), exe, "worker")
	worker.ExtraFiles = []*os.File{life, control, readyW}
	worker.Stdout, worker.Stderr = os.Stdout, os.Stderr
	if err := worker.Start(); err != nil {
		os.Exit(3)
	}
	_ = readyW.Close()
	var signal [1]byte
	if _, err := io.ReadFull(readyR, signal[:]); err != nil {
		os.Exit(5)
	}
	os.Exit(0)
}

func reviewProcessCommand(ctx context.Context, exe, mode string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestReviewProcessHelper$")
	cmd.Env = append(os.Environ(), "DNSHOOK_REVIEW_PROCESS="+mode)
	return cmd
}

func reviewProcessPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = w.Close()
		_ = r.Close()
	})
	return r, w
}

func TestReviewWaitDelayCleansRemainingWorker(t *testing.T) {
	t.Parallel()
	lifeR, lifeW := reviewProcessPipe(t)
	controlR, controlW := reviewProcessPipe(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := reviewProcessCommand(ctx, exe, "wrapper")
	cmd.ExtraFiles = []*os.File{lifeW, controlR}
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	cmd.WaitDelay = 20 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- runGroup(cmd) }()
	var ready [5]byte
	if _, err = io.ReadFull(lifeR, ready[:]); err != nil {
		t.Fatal(err)
	}
	if err = <-done; !errors.Is(err, exec.ErrWaitDelay) {
		t.Fatalf("wrapper wait: %v", err)
	}
	// Runner's deferred cancellation must not leave a worker from this turn.
	cancel()
	_ = lifeW.Close()
	_ = controlR.Close()
	_, _ = controlW.WriteString("x")
	_ = controlW.Close()
	remaining, err := io.ReadAll(lifeR)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Fatalf("worker outlived the completed invocation: %q", remaining)
	}
}
