package dnshook_test

import (
	"fmt"

	"github.com/djylb/dnshook"
)

func ExampleRoutes_Match() {
	routes := dnshook.Routes{
		{Name: "fallback", Enabled: true},
		{Name: "zone", Domains: []string{"example.com"}, Enabled: true},
	}
	if err := routes.Validate(); err != nil {
		fmt.Println(err)
		return
	}
	hook, _, ok := routes.Match("_challenge.WWW.Example.com.")
	fmt.Println(hook, ok)
	// Output: zone true
}
