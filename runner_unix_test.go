//go:build unix

package dnshook_test

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djylb/dnshook"
)

func load(t *testing.T, hooks ...dnshook.Hook) map[string]*dnshook.Definition {
	t.Helper()
	defs, err := dnshook.Load(hooks, nil)
	if err != nil {
		t.Fatal(err)
	}
	return defs
}

func shell(body string) dnshook.Hook {
	return dnshook.Hook{Name: "h", Command: []string{"/bin/sh", "-c", body, "hook", "fixed"}}
}

func TestLoad(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "bad")
	if err := os.WriteFile(file, []byte("no equals"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	good := shell("exit 0")
	good.Name = "Upper Case !"
	load(t, good)
	for _, bad := range [][]dnshook.Hook{
		{{Name: "a", Command: []string{"hook"}}}, {{Name: "a", Command: []string{missing}}},
		{{Name: "a", Command: []string{file}}}, {{Name: "a"}}, {{Command: good.Command}},
		{good, good}, {{Name: "a", Command: good.Command, EnvFile: "relative"}},
		{{Name: "a", Command: good.Command, EnvFile: missing}}, {{Name: "a", Command: good.Command, EnvFile: file}},
		{{Name: "a", Command: good.Command, MaxTimeout: -1}},
	} {
		if _, err := dnshook.Load(bad, nil); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	var r dnshook.Runner
	if res, err := r.Run(t.Context(), load(t)["missing"], dnshook.Invocation{}); !errors.Is(err, dnshook.ErrNoHook) || res.OK() {
		t.Fatalf("missing: %v %v", res, err)
	}
}

func TestArgsEnvAndClock(t *testing.T) {
	t.Setenv("HOOK_TEST", "inherited")
	h := shell(`printf '%s|' "$@"; printf '%s|%s|%s|%s\033' "$HOOK_TEST" "$MODE" "$TOKEN" "${#TOKEN}" >&2`)
	h.EnvFile = filepath.Join(t.TempDir(), "vars")
	other := h
	other.Name, other.EnvFile = "other", ""
	reads := 0
	defs, err := dnshook.Load([]dnshook.Hook{h, other}, func(path string) ([]byte, error) {
		if path != h.EnvFile {
			t.Fatalf("unexpected read: %q", path)
		}
		reads++
		return []byte("HOOK_TEST=replaced\nMODE=wrong\nTOKEN=abcdef\nSHORT=abc\nEMPTY=\n"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	h.Command[0] = "changed"
	var now time.Time
	r := dnshook.Runner{Now: func() time.Time { now = now.Add(3 * time.Second); return now }}
	in := dnshook.Invocation{Args: []string{"add", "_challenge.example", "$x; *", ""}, Env: []string{"MODE=old", "MODE=new"}}
	for range 2 {
		res, runErr := r.Run(t.Context(), defs["h"], in)
		if runErr != nil || res.Took != 3*time.Second || res.Output != "fixed|add|_challenge.example|$x; *||[redacted]|new|[redacted]|6\\x1b" {
			t.Fatalf("result: %+v %v", res, runErr)
		}
	}
	in.Env = append(in.Env, "TOKEN=")
	res, err := r.Run(t.Context(), defs["other"], in)
	if err != nil || reads != 1 || !strings.HasSuffix(res.Output, "inherited|new||0\\x1b") {
		t.Fatalf("other: %+v %v reads=%d", res, err, reads)
	}
}

func TestExit(t *testing.T) {
	t.Parallel()
	var r dnshook.Runner
	res, err := r.Run(t.Context(), load(t, shell("echo 'bad token' >&2; echo more; exit 3"))["h"], dnshook.Invocation{})
	he, ok := errors.AsType[*dnshook.HookError](err)
	if !ok || res.OK() || res.Exit != 3 || he.Hook != "h" || he.Result != res || err.Error() != "dns hook h: exit=3: bad token" {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestOutputTail(t *testing.T) {
	t.Parallel()
	var r dnshook.Runner
	h := shell(`i=0; while [ "$i" -lt 2000 ]; do echo "line $i"; i=$((i+1)); done; echo END`)
	res, err := r.Run(t.Context(), load(t, h)["h"], dnshook.Invocation{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Output) != dnshook.MaxOutput+len("…") || !strings.HasPrefix(res.Output, "…") || !strings.HasSuffix(res.Output, "line 1999\nEND\n") {
		t.Fatalf("tail length %d", len(res.Output))
	}
}

func TestStartFailure(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "secret-name")
	if err := os.Symlink("/bin/sh", path); err != nil {
		t.Fatal(err)
	}
	h := dnshook.Hook{Name: "h", Command: []string{path}, EnvFile: path}
	defs, err := dnshook.Load([]dnshook.Hook{h}, func(string) ([]byte, error) { return []byte("KEY=secret-name"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	var r dnshook.Runner
	res, err := r.Run(t.Context(), defs["h"], dnshook.Invocation{})
	if _, ok := errors.AsType[*dnshook.HookError](err); !ok || res.Exit != -1 || strings.Contains(res.Output, "secret-name") || !strings.Contains(res.Output, dnshook.Redacted) {
		t.Fatalf("%+v %v", res, err)
	}
}

// Expire only when the child has signalled readiness.
type manualDeadline chan struct{}

func (d manualDeadline) Done() <-chan struct{}     { return d }
func (manualDeadline) Deadline() (time.Time, bool) { return time.Time{}, false }
func (manualDeadline) Value(any) any               { return nil }
func (d manualDeadline) Err() error {
	select {
	case <-d:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func TestTimeoutKillsChild(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ready, block := filepath.Join(dir, "ready"), filepath.Join(dir, "block")
	mkfifo := exec.CommandContext(t.Context(), "mkfifo", "ready", "block")
	mkfifo.Dir = dir
	if err := mkfifo.Run(); err != nil {
		t.Fatal(err)
	}
	// Only the child holds the writer. EOF proves it died even if the
	// operating system has not yet reaped its process table entry.
	h := shell(`(exec 3>"$2"; printf x >&3; read -r line <"$3") & wait`)
	d := load(t, h)["h"]
	ctx := make(manualDeadline)
	var r dnshook.Runner
	done := make(chan error, 1)
	go func() {
		_, err := r.Run(ctx, d, dnshook.Invocation{Args: []string{ready, block}})
		done <- err
	}()
	f, err := os.OpenInRoot(dir, "ready")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var signal [1]byte
	_, err = io.ReadFull(f, signal[:])
	close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	he, ok := errors.AsType[*dnshook.HookError](<-done)
	if !ok || !he.Result.TimedOut || he.Result.Exit != -1 || !strings.Contains(he.Error(), "(timeout)") {
		t.Fatalf("timeout: %v", he)
	}
	if _, err = f.Read(signal[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("child writer still open: %v", err)
	}
}

func TestDefinitionAccessors(t *testing.T) {
	t.Parallel()
	h := shell("exit 0")
	h.EnvFile = filepath.Join(t.TempDir(), "vars")
	if err := os.WriteFile(h.EnvFile, []byte("KEY=secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := load(t, h)[h.Name]
	if d.Name() != h.Name || d.EnvFile() != h.EnvFile || d.MaxTimeout() != dnshook.DefaultTimeout {
		t.Fatalf("definition: %q %q %v", d.Name(), d.EnvFile(), d.MaxTimeout())
	}
	command := d.Command()
	if !slices.Equal(command, h.Command) {
		t.Fatalf("command %q", command)
	}
	command[0] = "modified"
	if !slices.Equal(d.Command(), h.Command) {
		t.Error("Command returned the internal slice")
	}
	h.MaxTimeout = time.Second
	if got := load(t, h)[h.Name].MaxTimeout(); got != time.Second {
		t.Fatalf("explicit timeout %v", got)
	}
}

func TestRunContextBeforeStart(t *testing.T) {
	t.Parallel()
	d := load(t, shell("echo unexpected"))["h"]
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Time{})
	defer stop()
	var r dnshook.Runner
	for _, ctx := range []context.Context{cancelled, expired} {
		res, err := r.Run(ctx, d, dnshook.Invocation{})
		if !errors.Is(err, ctx.Err()) || res != (dnshook.Result{Hook: "h", Exit: -1}) {
			t.Errorf("already done: %+v %v", res, err)
		}
	}

	// End the context between acquiring the turn and cmd.Start's check.
	ctx, interrupt := context.WithCancel(t.Context())
	defer interrupt()
	r.Now = func() time.Time { interrupt(); return time.Time{} }
	res, err := r.Run(ctx, d, dnshook.Invocation{})
	if !errors.Is(err, context.Canceled) || res != (dnshook.Result{Hook: "h", Exit: -1}) {
		t.Fatalf("cancel before start: %+v %v", res, err)
	}
}
