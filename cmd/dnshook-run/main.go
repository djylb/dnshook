// Command dnshook-run selects and executes a single configured hook.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/djylb/dnshook"
)

type config struct {
	Hooks  []dnshook.Hook `json:"hooks"`
	Routes dnshook.Routes `json:"routes"`
}

// report keeps the CLI wire format independent of the library's Result.
type report struct {
	Hook     string `json:"hook"`
	Output   string `json:"output"`
	Exit     int    `json:"exit"`
	TookMs   int64  `json:"tookMs"`
	TimedOut bool   `json:"timedOut,omitempty"`
}

var errUsage = errors.New("usage: dnshook-run config.json action fqdn value")

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	const argCount = 4
	if len(args) != argCount {
		return errUsage
	}
	cfg, defs, err := loadConfig(args[0])
	if err != nil {
		return err
	}
	name, timeout, ok := cfg.Routes.Match(args[2])
	if !ok || defs[name] == nil {
		return dnshook.ErrNoHook
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var runner dnshook.Runner
	result, runErr := runner.Run(ctx, defs[name], dnshook.Invocation{Timeout: timeout, Args: args[1:]})
	if runErr == nil {
		return write(out, result)
	}
	// A hook that ran and failed still has its output and exit code to show;
	// any other error means nothing ran.
	if he, ok := errors.AsType[*dnshook.HookError](runErr); ok {
		if err = write(out, he.Result); err != nil {
			return err
		}
	}
	return fmt.Errorf("run: %w", runErr)
}

func loadConfig(path string) (config, map[string]*dnshook.Definition, error) {
	var cfg config
	data, err := os.ReadFile(path) //nolint:gosec // G703: The operator explicitly selects the local configuration path.
	if err != nil {
		return cfg, nil, fmt.Errorf("read config: %w", err)
	}
	if err = json.Unmarshal(data, &cfg); err != nil {
		return cfg, nil, fmt.Errorf("decode config: %w", err)
	}
	if err = cfg.Routes.Validate(); err != nil {
		return cfg, nil, fmt.Errorf("routes: %w", err)
	}
	defs, err := dnshook.Load(cfg.Hooks, nil)
	if err != nil {
		return cfg, nil, fmt.Errorf("load: %w", err)
	}
	return cfg, defs, nil
}

func write(out io.Writer, r dnshook.Result) error {
	summary := report{
		Hook: r.Hook, Output: r.Output, Exit: r.Exit,
		TookMs: r.Took.Milliseconds(), TimedOut: r.TimedOut,
	}
	if err := json.NewEncoder(out).Encode(summary); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	return nil
}
