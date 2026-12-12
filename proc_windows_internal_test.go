//go:build windows

package dnshook

import (
	"os/exec"
	"strconv"
	"testing"
	"unsafe"
)

func TestExtendedLimitsSize(t *testing.T) {
	t.Parallel()
	const size32, size64 = 112, 144
	want := uintptr(size64)
	if strconv.IntSize == 32 {
		want = size32
	}
	if got := unsafe.Sizeof(extendedLimits{}); got != want {
		t.Fatalf("extended limits on %d-bit Windows: got %d bytes, want %d", strconv.IntSize, got, want)
	}
}

func TestJobFallback(t *testing.T) {
	t.Parallel()
	// A nil job simulates creation failure. A null handle causes Windows
	// to reject assignment even if the command is still running.
	api := systemJobs()
	if api == nil {
		t.Fatal("Windows job API unavailable")
	}
	invalid := &jobObject{api: api}
	for _, job := range []*jobObject{nil, invalid} {
		cmd := exec.CommandContext(t.Context(), "cmd.exe", "/c", "echo ready")
		if err := runWithJob(cmd, job); err != nil {
			t.Fatal(err)
		}
		if !cmd.ProcessState.Success() {
			t.Fatal(cmd.ProcessState)
		}
	}
}

func TestWindowsRunGroup(t *testing.T) {
	t.Parallel()
	cmd := exec.CommandContext(t.Context(), "cmd.exe", "/c", "exit 7")
	if err := runGroup(cmd); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 7 {
		t.Fatalf("state %v, error %v", cmd.ProcessState, err)
	}
}
