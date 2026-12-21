package libdns_test

import (
	"context"
	"errors"
	"testing"

	adapter "github.com/djylb/dnshook/libdns"
	"github.com/libdns/libdns"
)

func FuzzReviewCompletedPrefix(f *testing.F) {
	f.Add(byte(2), byte(0), "value")
	f.Add(byte(2), byte(1), "value")
	f.Add(byte(8), byte(8), "value")
	f.Fuzz(func(t *testing.T, rawCount, rawCancel byte, value string) {
		if len(value) > 64 {
			t.Skip()
		}
		n := 1 + int(rawCount)%16
		cancelAt := int(rawCancel) % (n + 1)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if cancelAt == 0 {
			cancel()
		}
		calls := 0
		a := adapter.Adapter{Add: func(context.Context, string, string) error {
			calls++
			if calls == cancelAt {
				cancel()
			}
			return nil
		}}
		records := make([]libdns.Record, n)
		for i := range records {
			records[i] = libdns.TXT{Name: "_challenge", Text: value}
		}
		done, err := a.AppendRecords(ctx, "example.org.", records)
		if calls != cancelAt || len(done) != cancelAt {
			t.Fatalf("completed prefix: calls=%d records=%d, want=%d", calls, len(done), cancelAt)
		}
		checkReviewPrefixError(t, err, cancelAt < n)
	})
}

func checkReviewPrefixError(t *testing.T, err error, canceled bool) {
	t.Helper()
	if canceled && !errors.Is(err, context.Canceled) || !canceled && err != nil {
		t.Fatalf("unexpected cancellation result: %v", err)
	}
}
