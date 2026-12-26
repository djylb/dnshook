//go:build unix

//nolint:wrapcheck // The README shows these functions, with errors passed on as they are.
package dnshook_test

import (
	"context"
	"fmt"

	"github.com/djylb/dnshook"
)

func change(ctx context.Context, runner *dnshook.Runner, action, name, value string) (string, error) {
	hooks, err := dnshook.Load([]dnshook.Hook{
		{Name: "office", Command: []string{"/bin/echo"}}, // your script
	}, nil)
	if err != nil {
		return "", err
	}
	routes := dnshook.Routes{
		{Name: "office", Domains: []string{"example.org"}, Enabled: true},
	}
	hook, timeout, ok := routes.Match(name)
	if !ok {
		return "", dnshook.ErrNoHook
	}
	result, err := runner.Run(ctx, hooks[hook], dnshook.Invocation{
		Args:    []string{action, name, value},
		Timeout: timeout,
	})
	return result.Output, err
}

func ExampleRunner_Run() {
	var runner dnshook.Runner
	out, err := change(context.Background(), &runner, "add", "www.example.org", "192.0.2.7")
	fmt.Println(out, err)
	// Output:
	// add www.example.org 192.0.2.7
	//  <nil>
}
