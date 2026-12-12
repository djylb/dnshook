package dnshook

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"
)

// Only LimitFlags is set. The basic limits occupy 48 bytes on 32-bit
// Windows and 64 on 64-bit Windows, followed by IO_COUNTERS and four
// SIZE_T fields in JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
const basicLimitSize = 32 + 4*unsafe.Sizeof(uintptr(0))

type extendedLimits struct {
	_     [2]int64
	flags uint32
	_     [basicLimitSize - 20]byte
	_     [6]uint64
	_     [4]uintptr
}

type jobAPI struct {
	create, set, assign, terminate *syscall.LazyProc
}

// Resolve and cache the system entry points together. If they are
// unavailable every invocation can still use plain process cancellation.
var systemJobs = sync.OnceValue(loadJobAPI) //nolint:gochecknoglobals // The immutable kernel32 entry points are shared across all runners.

func loadJobAPI() *jobAPI {
	root := os.Getenv("SystemRoot")
	if !filepath.IsAbs(root) {
		return nil
	}
	kernel := syscall.NewLazyDLL(filepath.Join(root, "System32", "kernel32.dll"))
	api := &jobAPI{
		create:    kernel.NewProc("CreateJobObjectW"),
		set:       kernel.NewProc("SetInformationJobObject"),
		assign:    kernel.NewProc("AssignProcessToJobObject"),
		terminate: kernel.NewProc("TerminateJobObject"),
	}
	for _, proc := range []*syscall.LazyProc{api.create, api.set, api.assign, api.terminate} {
		if proc.Find() != nil {
			return nil
		}
	}
	return api
}

type jobObject struct {
	api    *jobAPI
	handle syscall.Handle
}

func newJob() *jobObject {
	const (
		extendedLimitInformation = 9
		killOnClose              = 0x2000
	)
	api := systemJobs()
	if api == nil {
		return nil
	}
	h, _, _ := api.create.Call(0, 0)
	if h == 0 {
		return nil
	}
	limits := extendedLimits{flags: killOnClose}
	ok, _, _ := api.set.Call(h, extendedLimitInformation, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits)) //nolint:gosec // G103: SetInformationJobObject reads this fixed-size structure during Call.
	if ok == 0 {
		_ = syscall.CloseHandle(syscall.Handle(h))
		return nil
	}
	return &jobObject{api: api, handle: syscall.Handle(h)}
}

func (j *jobObject) add(p *os.Process) bool {
	var assigned bool
	err := p.WithHandle(func(h uintptr) {
		ok, _, _ := j.api.assign.Call(uintptr(j.handle), h)
		assigned = ok != 0
	})
	return err == nil && assigned
}

func runGroup(cmd *exec.Cmd) error {
	job := newJob()
	if job != nil {
		defer func() { _ = syscall.CloseHandle(job.handle) }()
	}
	return runWithJob(cmd, job)
}

// A child started between Start and assignment can escape the job.
// Publish the assignment outcome to Cancel before it chooses how to kill.
func runWithJob(cmd *exec.Cmd, job *jobObject) error {
	if job == nil {
		return cmd.Run() //nolint:wrapcheck // Preserve the original command error for redaction.
	}
	ready := make(chan struct{})
	var assigned bool
	killProcess := cmd.Cancel
	cmd.Cancel = func() error {
		<-ready
		if !assigned {
			return killProcess()
		}
		ok, _, killErr := job.api.terminate.Call(uintptr(job.handle), 1)
		if ok == 0 {
			return fmt.Errorf("TerminateJobObject: %w", killErr)
		}
		return nil
	}
	if err := cmd.Start(); err != nil {
		return err //nolint:wrapcheck // The original start error becomes the redacted command output.
	}
	assigned = job.add(cmd.Process)
	close(ready)
	return cmd.Wait() //nolint:wrapcheck // A killed process with no output reports the original wait error.
}
