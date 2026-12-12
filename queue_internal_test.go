package dnshook

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
)

func TestFIFOOrder(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var f fifo
		if err := f.acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
		const n = 8
		order := make(chan int, n)
		for i := range n {
			go func() {
				if err := f.acquire(t.Context()); err != nil {
					t.Error(err)
					return
				}
				order <- i
				f.release()
			}()
			synctest.Wait()
		}
		ctx, cancel := context.WithCancel(t.Context())
		gaveUp := make(chan error, 1)
		go func() { gaveUp <- f.acquire(ctx) }()
		synctest.Wait()
		cancel()
		if err := <-gaveUp; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled waiter: %v", err)
		}
		f.release()
		for i := range n {
			if got := <-order; got != i {
				t.Fatalf("turn %d went to %d", i, got)
			}
		}
	})
}

func TestCancelledReplacementDoesNotReviveOlderCall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var r Runner
		d := &Definition{name: "hook"}
		q := r.queue(d.Name())
		if err := q.acquire(t.Context(), ""); err != nil {
			t.Fatal(err)
		}
		// The held turn prevents any command from starting. A cancelled
		// replacement forgets its generation, leaving the earlier one stale.
		wait := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				res, err := r.Run(ctx, d, Invocation{CoalesceKey: "key"})
				if res != (Result{Hook: d.Name(), Exit: -1}) {
					t.Errorf("skipped invocation: %+v", res)
				}
				done <- err
			}()
			synctest.Wait()
			return done
		}
		first, cancelFirst := context.WithCancel(t.Context())
		last, cancelLast := context.WithCancel(t.Context())
		one := wait(first)
		two := wait(t.Context())
		three := wait(last)
		cancelFirst()
		if err := <-one; !errors.Is(err, context.Canceled) || len(q.gen) != 1 {
			t.Fatalf("lost latest generation: %v", err)
		}
		cancelLast()
		if err := <-three; !errors.Is(err, context.Canceled) || len(q.gen) != 0 {
			t.Fatalf("retained cancelled generation: %v", err)
		}
		q.turn.release()
		if err := <-two; !errors.Is(err, ErrSuperseded) {
			t.Fatalf("revived older call: %v", err)
		}
	})
}

// Cancel exactly between removal from the wait list and notification.
// The cancelled waiter owns the turn and must pass it on.
func TestFIFOCancelAtHandoff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := fifo{busy: true}
		ctx, cancel := context.WithCancel(t.Context())
		gaveUp := make(chan error, 1)
		go func() { gaveUp <- f.acquire(ctx) }()
		synctest.Wait()
		next := make(chan error, 1)
		go func() { next <- f.acquire(t.Context()) }()
		synctest.Wait()
		f.mu.Lock()
		turn := f.q[0]
		f.q = f.q[1:]
		f.mu.Unlock()
		cancel()
		if err := <-gaveUp; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		close(turn)
		if err := <-next; err != nil {
			t.Fatal(err)
		}
		f.release()
	})
}
