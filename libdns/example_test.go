package libdns_test

import (
	"context"
	"fmt"

	"github.com/djylb/dnshook"
	adapter "github.com/djylb/dnshook/libdns"
	"github.com/libdns/libdns"
)

func ExampleAdapter() {
	provider := adapter.Adapter{
		Add: func(_ context.Context, fqdn, value string) error {
			name, ok := dnshook.NormDomain(fqdn)
			fmt.Println(name, ok, value)
			return nil
		},
	}
	_, err := provider.AppendRecords(context.Background(), "Example.org.", []libdns.Record{
		libdns.TXT{Name: "www", Text: "hello"},
	})
	if err != nil {
		fmt.Println(err)
	}
	// Output: www.example.org true hello
}
