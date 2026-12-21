package dnshook_test

import (
	"strings"
	"testing"

	"github.com/djylb/dnshook"
)

func FuzzReviewRouteNormalization(f *testing.F) {
	const routeName = "zone"
	f.Add("Example.ORG.")
	f.Add("_acme-challenge.example.org")
	f.Add("")
	f.Fuzz(func(t *testing.T, name string) {
		if len(name) > 512 {
			t.Skip()
		}
		n, ok := dnshook.NormDomain(name)
		if !ok {
			return
		}
		if again, valid := dnshook.NormDomain(n); !valid || again != n {
			t.Fatalf("normalization not idempotent: %q", n)
		}
		routes := dnshook.Routes{{Name: routeName, Domains: []string{n}, Enabled: true}}
		if err := routes.Validate(); err != nil {
			t.Fatal(err)
		}
		if got, _, matched := routes.Match(strings.ToUpper(n) + "."); !matched || got != routeName {
			t.Fatalf("valid normalized name did not select its route: %q", n)
		}
		if !dnshook.Under(n, n) {
			t.Fatalf("name is not under itself: %q", n)
		}
	})
}
