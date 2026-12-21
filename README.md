# dnshook

Route DNS names to external commands in Go. The root module uses only the
standard library. The separate [libdns adapter](libdns) maps TXT appends
and deletes to your callbacks and returns the successful prefix on failure
or cancellation. A running callback must honor its context; no further
callback starts after the adapter observes cancellation.

```go
func update(ctx context.Context, runner *dnshook.Runner, name, value string) error {
    routes := dnshook.Routes{
        {Name: "zone", Domains: []string{"example.org"}, Enabled: true},
    }
    if err := routes.Validate(); err != nil {
        return err
    }
    hooks, err := dnshook.Load([]dnshook.Hook{
        {Name: "zone", Command: []string{"/opt/hooks/update"}, EnvFile: "/etc/hooks/zone.env"},
    }, os.ReadFile)
    if err != nil {
        return err
    }
    hook, timeout, ok := routes.Match(name)
    if !ok || !dnshook.Under(name, "example.org") {
        return dnshook.ErrNoHook
    }
    _, err = runner.Run(ctx, hooks[hook], dnshook.Invocation{
        Args: []string{"add", name, value}, Timeout: timeout,
    })
    return err
}
```

Load once per configuration and keep the same runner across changes.
The longest matching label suffix wins. Route suffixes and `NormDomain`
accept underscores, including delegated zones such as
`_acme-challenge.example.org`. Use `ValidHost` for host names, which
exclude underscores. One enabled route may omit domains
to serve as the default. The host owns authorization. After `Match`, check
the selected hook's allowed suffixes with `Under`. If authorization fails,
treat the name as unserved and do not try another route.

Calls run FIFO per hook name. Set `CoalesceKey` only for calls that replace
state, such as setting all addresses for one name. Never use it for adds
or deletes. A newer call supersedes waiting calls with the same hook and
key, even if the newer call is later cancelled. A running call finishes.

Check the error from `Run` to tell whether a call was skipped. `ErrNoHook`,
`ErrSuperseded` and context errors leave `Output` empty and `Exit` at -1.
A failed start or unsuccessful command returns a `*HookError`.

Commands run directly. The environment starts with inherited values,
then the file's literal `KEY=VALUE` lines, then `Invocation.Env`. Every
nonempty file value is redacted wherever it occurs in the combined
output, even a single digit like `1`. Redaction covers write boundaries
and happens before truncation to the last 4 KiB. The executor drops
possible secret fragments at the start of the retained buffer.

Tabs and newlines are preserved. Other ASCII controls use `\xNN` escapes.
C1 and bidirectional formatting controls use `\u{XXXX}` (for example,
`\u{009B}` and `\u{202E}`).

The default timeout is 60 seconds. On cancellation or timeout, Unix kills
the hook's process group. It also terminates remaining processes in that
group when the command exits, including when output collection exceeds
the wait delay. Windows terminates its kill-on-close Job
Object. Children started before Windows assigns the hook to the job can
escape. If job creation or assignment fails, Windows still runs the
command and kills only the hook process on cancellation or timeout.
Other platforms also kill only the hook process.

## Try it locally

Save this as `hooks.json`, replacing the script path with its absolute path.
Optional `maxTimeout` and route `timeout` use nanoseconds. The CLI reports
elapsed milliseconds in `tookMs`. Library callers receive `Result.Took`
as a `time.Duration` and choose their own serialization.

```json
{
  "hooks": [{"name":"local", "command":["/path/to/examples/zonefile-hook.sh", "local.zone"]}],
  "routes": [{"name":"local", "domains":["example.org"], "enabled":true}]
}
```

```sh
go run ./cmd/dnshook-run hooks.json add _challenge.example.org token
cat local.zone
go run ./cmd/dnshook-run hooks.json del _challenge.example.org token
```

The example maintains a local TXT fragment for a single writer.

Apache-2.0 · D-Jy
