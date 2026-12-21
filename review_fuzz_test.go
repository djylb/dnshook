package dnshook

import (
	"strings"
	"testing"
)

func FuzzReviewRouteNormalization(f *testing.F) {
	f.Add("Example.ORG.")
	f.Add("_acme-challenge.example.org")
	f.Add("")
	f.Fuzz(func(t *testing.T, name string) {
		if len(name) > 512 {
			t.Skip()
		}
		n, ok := NormDomain(name)
		if !ok {
			return
		}
		if again, valid := NormDomain(n); !valid || again != n {
			t.Fatalf("normalization not idempotent: %q", n)
		}
		routes := Routes{{Name: "zone", Domains: []string{n}, Enabled: true}}
		if err := routes.Validate(); err != nil {
			t.Fatal(err)
		}
		if got, _, matched := routes.Match(strings.ToUpper(n) + "."); !matched || got != "zone" {
			t.Fatalf("valid normalized name did not select its route: %q", n)
		}
		if !Under(n, n) {
			t.Fatalf("name is not under itself: %q", n)
		}
	})
}
