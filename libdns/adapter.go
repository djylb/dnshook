// Package libdns adapts TXT callbacks to the libdns record interfaces.
package libdns

import (
	"context"
	"errors"
	"strings"

	"github.com/libdns/libdns"
)

// Adapter handles one TXT value at a time. Callbacks receive an absolute
// name without its final dot and are responsible for any cleanup. A running
// callback must honor its context; cancellation stops subsequent callbacks.
type Adapter struct {
	Add    func(ctx context.Context, fqdn, value string) error
	Delete func(ctx context.Context, fqdn, value string) error
}

var (
	_ libdns.RecordAppender = Adapter{}
	_ libdns.RecordDeleter  = Adapter{}

	errType     = errors.New("dns hook: only TXT records are supported")
	errCallback = errors.New("dns hook: missing TXT callback")
)

// AppendRecords calls Add in order, returning the successful prefix on error.
func (a Adapter) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return each(ctx, zone, records, a.Add)
}

// DeleteRecords calls Delete in order, returning the successful prefix on error.
func (a Adapter) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return each(ctx, zone, records, a.Delete)
}

func each(ctx context.Context, zone string, records []libdns.Record, call func(context.Context, string, string) error) ([]libdns.Record, error) {
	var done []libdns.Record
	for _, rec := range records {
		if err := ctx.Err(); err != nil {
			return done, err
		}
		rr := rec.RR()
		if rr.Type != "TXT" {
			return done, errType
		}
		if call == nil {
			return done, errCallback
		}
		fqdn := strings.TrimSuffix(libdns.AbsoluteName(rr.Name, zone), ".")
		if err := call(ctx, fqdn, rr.Data); err != nil {
			return done, err
		}
		done = append(done, rec)
	}
	return done, nil
}
