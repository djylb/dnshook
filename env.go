package dnshook

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"strings"
)

var errEnvLine = errors.New("not KEY=VALUE")

// readEnv parses KEY=VALUE lines; blank lines and # comments are skipped,
// nothing is expanded or unquoted.
func readEnv(read func(string) ([]byte, error), path string) ([]string, error) {
	b, err := read(path)
	if err != nil {
		return nil, err
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		k, _, ok := strings.Cut(line, "=")
		if !ok || k == "" || strings.ContainsAny(k, " \t") {
			return nil, fmt.Errorf("%s:%d: %w", path, n, errEnvLine)
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}
