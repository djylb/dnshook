package libdns_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	adapter "github.com/djylb/dnshook/libdns"
	"github.com/libdns/libdns"
)

var errFailed = errors.New("failed")

func TestAdapter(t *testing.T) {
	t.Parallel()
	var calls []string
	callback := func(action string) func(context.Context, string, string) error {
		return func(ctx context.Context, name, value string) error {
			if ctx != t.Context() {
				t.Error("context changed")
			}
			calls = append(calls, action+" "+name+" "+value)
			if value == "bad" {
				return errFailed
			}
			return nil
		}
	}
	a := adapter.Adapter{Add: callback("add"), Delete: callback("del")}
	records := []libdns.Record{
		libdns.RR{Type: "TXT", Name: "_challenge.www", Data: "a"},
		libdns.TXT{Name: "@", Text: "b"},
		libdns.TXT{Name: "other.test.", Text: "bad"},
		libdns.TXT{Name: "skipped", Text: "c"},
	}
	for action, run := range map[string]func(context.Context, string, []libdns.Record) ([]libdns.Record, error){"add": a.AppendRecords, "del": a.DeleteRecords} {
		calls = nil
		got, err := run(t.Context(), "example.com.", records)
		want := []string{action + " _challenge.www.example.com a", action + " example.com b", action + " other.test bad"}
		if !errors.Is(err, errFailed) || !reflect.DeepEqual(got, records[:2]) || !slices.Equal(calls, want) {
			t.Fatalf("%s: %v %v %v", action, got, err, calls)
		}
		calls = nil
		mixed := []libdns.Record{records[0], libdns.RR{Type: "A"}, records[1]}
		got, err = run(t.Context(), "example.com", mixed)
		if err == nil || !reflect.DeepEqual(got, records[:1]) || !slices.Equal(calls, want[:1]) {
			t.Fatalf("mixed records: %v %v %v", got, err, calls)
		}
	}
}

func TestZoneApex(t *testing.T) {
	t.Parallel()
	var names []string
	apply := func(_ context.Context, name, value string) error {
		names = append(names, name+"="+value)
		return nil
	}
	a := adapter.Adapter{Add: apply, Delete: apply}
	records := []libdns.Record{libdns.TXT{Name: "@", Text: "apex"}}
	added, err := a.AppendRecords(t.Context(), "example.org.", records)
	if err != nil || !reflect.DeepEqual(added, records) {
		t.Fatalf("append: %v %v", added, err)
	}
	deleted, err := a.DeleteRecords(t.Context(), "example.org.", added)
	if err != nil || !reflect.DeepEqual(deleted, records) {
		t.Fatalf("delete: %v %v", deleted, err)
	}
	if !slices.Equal(names, []string{"example.org=apex", "example.org=apex"}) {
		t.Fatalf("apex: %v", names)
	}
}
