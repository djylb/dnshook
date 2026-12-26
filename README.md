# dnshook

**Let users change their DNS records with a script of their own: pick the
command by domain name, run it safely, get its output back.**

Use it when your program sets DNS records and

- a user's DNS server has no API your program speaks, but the user can write a
  ten-line script for it;
- records of different domains go through different scripts or credentials;
- certificates by DNS-01 or dynamic addresses need a call such as
  `script add name value`.

It writes no DNS records itself. If you know the provider's API, call that
instead. For one fixed command and no secrets, `os/exec` is enough.

What it adds to `exec.Command`:

- **Routing.** The longest matching suffix chooses the hook, on label
  boundaries, with an optional default.
- **Order.** Calls of one hook run one after another. A newer call can replace
  the ones that still wait.
- **An end.** A hook has 60 seconds unless you set another limit. On Unix and
  Windows the processes it started are killed with it.
- **Output you can show.** The last 4 KiB, with the values of the hook's
  environment file redacted and control characters escaped.
- **No shell.** Arguments reach the command as they are.

```sh
go get github.com/djylb/dnshook
```

Requires Go 1.27.3. The root module uses only the standard library.

## Example

```go
func change(ctx context.Context, runner *dnshook.Runner, action, name, value string) (string, error) {
	hooks, err := dnshook.Load([]dnshook.Hook{
		{Name: "office", Command: []string{"/bin/echo"}}, // your script
	}, nil)
	if err != nil {
		return "", fmt.Errorf("load hooks: %w", err)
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
	if err != nil {
		return result.Output, fmt.Errorf("%s %s: %w", action, name, err)
	}
	return result.Output, nil
}
```

In a real program, load the hooks once per configuration and check user input
with `routes.Validate()`.

## Packages

| You want | Package |
| --- | --- |
| to route names and run commands | `dnshook` |
| to offer callbacks as a libdns provider for TXT records | `dnshook/libdns` (its own module) |
| to try a hook from the shell | `dnshook/cmd/dnshook-run` |

## Try a script

[zonefile-hook.sh](examples/zonefile-hook.sh) keeps TXT records in a file. Save
this as `hooks.json` with the absolute path of the script:

```json
{
  "hooks": [{"name": "local", "command": ["/path/to/examples/zonefile-hook.sh", "local.zone"]}],
  "routes": [{"name": "local", "domains": ["example.org"], "enabled": true}]
}
```

```sh
go run ./cmd/dnshook-run hooks.json add _challenge.example.org token
cat local.zone
```

## Good to know

- Keep one `Runner` for the whole process, also when the configuration changes:
  the order of calls lives in it.
- `Match` chooses, it does not authorize. If a hook may change only some names,
  check them with `Under`.
- `*HookError` means the command failed or could not start. Any other error from
  `Run` means it did not run.
- Paths of commands and environment files must be absolute.

See the [API reference](https://pkg.go.dev/github.com/djylb/dnshook) for the
rest.

## License

[Apache-2.0](LICENSE)
