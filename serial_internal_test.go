//go:build unix

package dnshook

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

const testShell = "/bin/sh"
const serialHook = "same"

func TestSerialAndCoalesce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	// Queue calls from distinct loads of the same name behind a held turn.
	var r Runner
	q := r.queue(serialHook)
	if err := q.turn.acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	first := enqueue(t, &r, log, "first", "", 1)
	old := enqueue(t, &r, log, "old", "x", 2)
	other := enqueue(t, &r, log, "other", "y", 3)
	last := enqueue(t, &r, log, "new", "x", 4)
	independent, err := Load([]Hook{{Name: "independent", Command: []string{testShell, "-c", "exit 0"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Run(t.Context(), independent["independent"], Invocation{CoalesceKey: "x"}); err != nil {
		t.Fatal(err)
	}
	q.turn.release()
	if err = <-old; !errors.Is(err, ErrSuperseded) {
		t.Fatalf("older: %v", err)
	}
	for _, done := range []<-chan error{first, other, last} {
		if err = <-done; err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	got, err := root.ReadFile("calls")
	if err != nil || string(got) != "first\nother\nnew\n" {
		t.Fatalf("log: %q, %v", got, err)
	}
}

func enqueue(t *testing.T, r *Runner, log, version, key string, n int) <-chan error {
	t.Helper()
	q := r.queue(serialHook)
	h := Hook{Name: serialHook, Command: []string{testShell, "-c", `echo "$1" >>"$2"`, serialHook, version, log}}
	defs, err := Load([]Hook{h}, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, runErr := r.Run(t.Context(), defs[serialHook], Invocation{CoalesceKey: key})
		done <- runErr
	}()
	for {
		q.turn.mu.Lock()
		waiting := len(q.turn.q)
		q.turn.mu.Unlock()
		if waiting == n {
			return done
		}
		runtime.Gosched()
	}
}

func TestTimeoutCap(t *testing.T) {
	t.Parallel()
	defs, err := Load([]Hook{
		{Name: "default", Command: []string{testShell}},
		{Name: "short", Command: []string{testShell}, MaxTimeout: 2 * time.Second},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := defs["default"].timeout(0); got != 60*time.Second {
		t.Fatalf("default timeout %v", got)
	}
	for req, want := range map[time.Duration]time.Duration{
		-1: 2 * time.Second, 0: 2 * time.Second, time.Second: time.Second, 3 * time.Second: 2 * time.Second,
	} {
		if got := defs["short"].timeout(req); got != want {
			t.Errorf("timeout(%v) = %v, want %v", req, got, want)
		}
	}
}

func TestCoalesceKeepsRunningCall(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	mkfifo := exec.CommandContext(t.Context(), "mkfifo", "ready", "resume")
	mkfifo.Dir = dir
	if err = mkfifo.Run(); err != nil {
		t.Fatal(err)
	}

	// Wait for the first process itself to signal readiness, then let
	// it complete only after its replacement has joined the FIFO.
	const body = `cd "$1" && echo started >ready && read -r line <resume && echo first >>calls`
	defs, err := Load([]Hook{{Name: serialHook, Command: []string{testShell, "-c", body, serialHook, dir}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var r Runner
	first := make(chan error, 1)
	go func() {
		_, runErr := r.Run(t.Context(), defs[serialHook], Invocation{CoalesceKey: "x"})
		first <- runErr
	}()
	if _, err = root.ReadFile("ready"); err != nil {
		t.Fatal(err)
	}
	next := enqueue(t, &r, filepath.Join(dir, "calls"), "next", "x", 1)
	if err = root.WriteFile("resume", []byte("go\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = <-first; err != nil {
		t.Fatalf("running call interrupted: %v", err)
	}
	if err = <-next; err != nil {
		t.Fatal(err)
	}
	got, err := root.ReadFile("calls")
	if err != nil || string(got) != "first\nnext\n" {
		t.Fatalf("execution order: %q, %v", got, err)
	}
}
