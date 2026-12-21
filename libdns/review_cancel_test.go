package libdns_test

import (
	"context"
	"errors"
	"testing"

	adapter "github.com/djylb/dnshook/libdns"
	"github.com/libdns/libdns"
)

func TestReviewBatchCancellation(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"append", "delete"} {
		for _, before := range []bool{false, true} {
			t.Run(action+map[bool]string{false: "/between", true: "/before"}[before], func(t *testing.T) {
				t.Parallel()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if before {
					cancel()
				}
				calls := 0
				call := func(context.Context, string, string) error {
					calls++
					cancel()
					return nil
				}
				a := adapter.Adapter{Add: call, Delete: call}
				run := a.AppendRecords
				if action == "delete" {
					run = a.DeleteRecords
				}
				records := []libdns.Record{libdns.TXT{Name: "one", Text: "a"}, libdns.TXT{Name: "two", Text: "b"}}
				done, err := run(ctx, "example.org.", records)
				want := 1
				if before {
					want = 0
				}
				if !errors.Is(err, context.Canceled) || calls != want || len(done) != want {
					t.Fatalf("calls=%d done=%d error=%v; want %d completed then cancellation", calls, len(done), err, want)
				}
			})
		}
	}
}

func BenchmarkReviewTXTBatch(b *testing.B) {
	a := adapter.Adapter{Add: func(context.Context, string, string) error { return nil }}
	records := []libdns.Record{libdns.TXT{Name: "one", Text: "a"}, libdns.TXT{Name: "two", Text: "b"}}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := a.AppendRecords(b.Context(), "example.org.", records); err != nil {
			b.Fatal(err)
		}
	}
}
