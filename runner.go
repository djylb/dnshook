package dnshook

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

// MaxOutput is the byte limit on combined output before escaping.
const MaxOutput = 4 << 10

// Invocation supplies arguments after the command prefix and KEY=VALUE
// overrides after the inherited environment and the hook's env file.
type Invocation struct {
	// CoalesceKey replaces earlier waiting calls with this non-empty key
	// on the same hook. It never interrupts a running process. Set it only
	// where the newest call makes the earlier ones pointless, as when a call
	// sets all addresses of a name, and never for adding or deleting a single
	// value. A call replaces the earlier ones even if it is cancelled itself.
	CoalesceKey string
	Args        []string
	Env         []string
	// Timeout is capped by the hook. Non-positive values use the cap.
	Timeout time.Duration
}

// Runner executes one process at a time per hook name, in arrival order.
// Its zero value is ready for concurrent use. Do not copy it after use.
//
// A command that runs out of time is killed. On Unix this covers its process
// group, and whatever is left of the group is also killed when the command
// exits. On Windows it covers the children in its job object; a child that
// starts before the command is assigned to the job can escape, and where no
// job can be made only the command is killed. Other systems kill only the
// command.
type Runner struct {
	// Now measures elapsed time. Set it before first use. Nil uses time.Now.
	Now func() time.Time

	queues map[string]*queue
	mu     sync.Mutex
}

func (r *Runner) queue(name string) *queue {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.queues == nil {
		r.queues = make(map[string]*queue)
	}
	q := r.queues[name]
	if q == nil {
		q = &queue{gen: make(map[string]uint64)}
		r.queues[name] = q
	}
	return q
}

// ErrNoHook indicates a missing or uninitialized definition.
var ErrNoHook = errors.New("dns hook: no hook for this name")

// Run waits for a turn, then executes the command directly. The context
// covers waiting and execution. The invocation timeout starts after waiting.
// ErrNoHook, ErrSuperseded and context errors mean the command was skipped.
// These leave Output empty and Exit at -1. A failed start or an unsuccessful
// run returns a *HookError, even when the process returned no exit code.
//
// The command inherits the environment of this process, then gets the
// lines of the env file and then Invocation.Env.
func (r *Runner) Run(ctx context.Context, d *Definition, in Invocation) (Result, error) {
	if d == nil || d.name == "" {
		return Result{Exit: -1}, ErrNoHook
	}
	q := r.queue(d.name)
	if err := q.acquire(ctx, in.CoalesceKey); err != nil {
		return Result{Hook: d.name, Exit: -1}, err
	}
	defer q.turn.release()
	if err := ctx.Err(); err != nil {
		return Result{Hook: d.name, Exit: -1}, err //nolint:wrapcheck // Preserve the context sentinel just as for a cancelled waiter.
	}
	now := r.Now
	if now == nil {
		now = time.Now
	}
	return d.exec(ctx, in, now)
}

func (d *Definition) exec(ctx context.Context, in Invocation, now func() time.Time) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout(in.Timeout))
	defer cancel()
	cmd := exec.CommandContext(ctx, d.command[0], slices.Concat(d.command[1:], in.Args)...) //nolint:gosec // G204: Load validates the absolute executable and arguments are passed directly without a shell.
	cmd.Env = slices.Concat(cmd.Environ(), d.env, in.Env)
	out := newTail(MaxOutput, d.secrets)
	cmd.Stdout, cmd.Stderr = out, out
	const waitDelay = 2 * time.Second
	cmd.WaitDelay = waitDelay
	start := now()
	err := runGroup(cmd)
	// The context can also expire during command preparation. Start checks
	// it again before creating a process.
	if cmd.Process == nil && ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return Result{Hook: d.name, Exit: -1}, err
	}
	res := Result{Hook: d.name, Took: now().Sub(start), Output: out.String()}
	if err == nil {
		return res, nil
	}
	res.Exit = -1
	if ee, ok := errors.AsType[*exec.ExitError](err); ok && ee.ExitCode() >= 0 {
		res.Exit = ee.ExitCode()
	}
	res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	if res.Exit == -1 && res.Output == "" {
		res.Output = escapeUntrusted(redact(err.Error(), d.secrets, false))
	}
	return res, &HookError{Hook: d.name, Result: res}
}

// HookError describes a command that failed to start, timed out or exited unsuccessfully.
type HookError struct {
	Hook   string
	Result Result
}

func (e *HookError) Error() string {
	s := fmt.Sprintf("dns hook %s: exit=%d", e.Hook, e.Result.Exit)
	if e.Result.TimedOut {
		s += " (timeout)"
	}
	if line, _, _ := strings.Cut(strings.TrimSpace(e.Result.Output), "\n"); line != "" {
		s += ": " + line
	}
	return s
}
