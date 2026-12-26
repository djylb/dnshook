package dnshook

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"
)

// DefaultTimeout caps a hook whose MaxTimeout is zero.
const DefaultTimeout = 60 * time.Second

// Hook describes a command prefix, its optional environment file and time limit.
// Both file paths must be absolute. Name may be any non-empty string. The
// environment file has literal KEY=VALUE lines, blank lines and # comments;
// nothing in it is expanded or unquoted.
type Hook struct {
	Name       string        `json:"name"`
	EnvFile    string        `json:"envFile,omitempty"`
	Command    []string      `json:"command"`
	MaxTimeout time.Duration `json:"maxTimeout,omitempty"`
}

// Definition is a validated hook with its environment already read.
// Obtain definitions from Load and share them across goroutines.
type Definition struct {
	name       string
	envFile    string
	command    []string
	env        []string
	secrets    []string
	maxTimeout time.Duration
}

// Name returns the hook name used for routing and queueing.
func (d *Definition) Name() string { return d.name }

// Command returns a copy of the executable path and fixed arguments.
func (d *Definition) Command() []string { return slices.Clone(d.command) }

// EnvFile returns the environment file path, or an empty string if unset.
func (d *Definition) EnvFile() string { return d.envFile }

// MaxTimeout returns the effective cap, including the default if applied.
func (d *Definition) MaxTimeout() time.Duration { return d.maxTimeout }

var (
	errRepeated = errors.New("duplicate hook name")
	errCommand  = errors.New("empty command")
	errPath     = errors.New("expected absolute path")
	errTimeout  = errors.New("negative maximum timeout")
)

// Load validates hooks and returns definitions keyed by unique hook name.
// Each env file is read once per hook using read (nil selects os.ReadFile).
func Load(hooks []Hook, read func(string) ([]byte, error)) (map[string]*Definition, error) {
	if read == nil {
		read = os.ReadFile
	}
	defs := make(map[string]*Definition, len(hooks))
	for i, h := range hooks {
		if h.Name == "" {
			return nil, fmt.Errorf("hook %d: %w", i, errName)
		}
		if defs[h.Name] != nil {
			return nil, fmt.Errorf("%q: %w", h.Name, errRepeated)
		}
		d, err := h.load(read)
		if err != nil {
			return nil, fmt.Errorf("hook %q: %w", h.Name, err)
		}
		defs[h.Name] = d
	}
	return defs, nil
}

func (h Hook) load(read func(string) ([]byte, error)) (*Definition, error) {
	if len(h.Command) == 0 {
		return nil, errCommand
	}
	if !filepath.IsAbs(h.Command[0]) {
		return nil, fmt.Errorf("command %q: %w", h.Command[0], errPath)
	}
	if _, err := exec.LookPath(h.Command[0]); err != nil {
		return nil, fmt.Errorf("command: %w", err)
	}
	if h.MaxTimeout < 0 {
		return nil, errTimeout
	}
	if h.MaxTimeout == 0 {
		h.MaxTimeout = DefaultTimeout
	}
	d := &Definition{name: h.Name, envFile: h.EnvFile, command: slices.Clone(h.Command), maxTimeout: h.MaxTimeout}
	if h.EnvFile != "" {
		if !filepath.IsAbs(h.EnvFile) {
			return nil, fmt.Errorf("env_file %q: %w", h.EnvFile, errPath)
		}
		env, err := readEnv(read, h.EnvFile)
		if err != nil {
			return nil, fmt.Errorf("env_file: %w", err)
		}
		d.env, d.secrets = env, envValues(env)
	}
	return d, nil
}

func (d *Definition) timeout(requested time.Duration) time.Duration {
	if requested <= 0 || requested > d.maxTimeout {
		return d.maxTimeout
	}
	return requested
}
