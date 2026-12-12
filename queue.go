package dnshook

import (
	"context"
	"errors"
	"sync"
)

// fifo is a lock granted in arrival order.
type fifo struct {
	q    []chan struct{}
	mu   sync.Mutex
	busy bool
}

// acquire waits for the turn of the caller (after the earlier callers);
// ctx ending first gives up the place.
func (f *fifo) acquire(ctx context.Context) error {
	f.mu.Lock()
	if !f.busy {
		f.busy = true
		f.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	f.q = append(f.q, ch)
	f.mu.Unlock()
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
	}
	f.mu.Lock()
	for i, c := range f.q {
		if c == ch {
			f.q = append(f.q[:i], f.q[i+1:]...)
			f.mu.Unlock()
			return ctx.Err() //nolint:wrapcheck // Preserve the context sentinel for a cancelled waiter.
		}
	}
	f.mu.Unlock()
	f.release()      // the turn came at the same time: hand it on
	return ctx.Err() //nolint:wrapcheck // Preserve the context sentinel for a cancelled waiter.
}

// release hands the turn to the next caller.
func (f *fifo) release() {
	f.mu.Lock()
	if len(f.q) == 0 {
		f.busy = false
		f.mu.Unlock()
		return
	}
	ch := f.q[0]
	f.q = f.q[1:]
	f.mu.Unlock()
	close(ch)
}

// Each name has one queue, independent of which definition a caller uses.
type queue struct {
	gen  map[string]uint64
	turn fifo
	mu   sync.Mutex
	next uint64
}

// acquire reserves a generation before joining the FIFO. A cancelled
// replacement removes its own generation without reviving an older one.
func (q *queue) acquire(ctx context.Context, key string) error {
	var mine uint64
	if key != "" {
		q.mu.Lock()
		q.next++
		mine = q.next
		q.gen[key] = mine
		q.mu.Unlock()
	}
	err := q.turn.acquire(ctx)
	if key == "" {
		return err
	}
	q.mu.Lock()
	latest := q.gen[key] == mine
	if latest {
		delete(q.gen, key)
	}
	q.mu.Unlock()
	if err != nil {
		return err
	}
	if !latest {
		q.turn.release()
		return ErrSuperseded
	}
	return nil
}

// ErrSuperseded means a newer call with the same key replaced a waiting call.
var ErrSuperseded = errors.New("dns hook: superseded by a newer call")
