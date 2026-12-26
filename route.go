package dnshook

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// NormName trims surrounding space, lowercases name and drops one final dot.
func NormName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// ValidHost reports whether s is an ASCII host name without a trailing dot.
// Internationalized labels must already be in A-label form.
func ValidHost(s string) bool {
	return !strings.ContainsRune(s, '_') && validName(s)
}

func validName(s string) bool {
	const maxName, maxLabel = 253, 63
	if len(s) > maxName {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > maxLabel || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !nameChar(c) {
				return false
			}
		}
	}
	return true
}

func nameChar(c rune) bool {
	return c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// NormDomain returns NormName(s) and whether it is a valid DNS suffix.
// DNS labels may also contain underscores, unlike host labels.
func NormDomain(s string) (string, bool) {
	d := NormName(s)
	return d, validName(d)
}

func withoutWildcard(s string) string {
	return strings.TrimPrefix(strings.TrimSpace(s), "*.")
}

// Under reports whether name equals suffix or is below it on a label
// boundary. Both names are normalized and a leading "*." is ignored.
func Under(name, suffix string) bool {
	return under(NormName(withoutWildcard(name)), NormName(withoutWildcard(suffix)))
}

func under(name, suffix string) bool {
	return suffix != "" && (name == suffix || strings.HasSuffix(name, "."+suffix))
}

// Route selects a hook by name. An enabled route without domains is the default.
type Route struct {
	Name    string        `json:"name"`
	Domains []string      `json:"domains,omitempty"`
	Timeout time.Duration `json:"timeout,omitempty"`
	Enabled bool          `json:"enabled"`
}

// Routes lists routes in tie-breaking order.
type Routes []Route

var (
	errDefaults = errors.New("dns hook: multiple enabled default routes")
	errName     = errors.New("empty hook name")
	errDomain   = errors.New("invalid ASCII DNS suffix")
)

// Validate checks enabled names, suffixes and uniqueness of the default.
// The caller controls which hooks are available and authorized.
func (routes Routes) Validate() error {
	hasDefault := false
	for i, r := range routes {
		if !r.Enabled {
			continue
		}
		if r.Name == "" {
			return fmt.Errorf("route %d: %w", i, errName)
		}
		if len(r.Domains) == 0 {
			if hasDefault {
				return errDefaults
			}
			hasDefault = true
		}
		for _, s := range r.Domains {
			if _, ok := NormDomain(withoutWildcard(s)); !ok {
				return fmt.Errorf("route %d: %q: %w", i, s, errDomain)
			}
		}
	}
	return nil
}

// Match returns the hook name and requested timeout of the longest matching
// enabled suffix, falling back to the default. The first equal match wins.
// Validate routes before use. Match skips invalid suffixes. It does not
// authorize: check the name with Under against what the chosen hook may
// change, and do not try another route if that fails.
func (routes Routes) Match(name string) (string, time.Duration, bool) {
	var hook string
	var timeout time.Duration
	n := NormName(withoutWildcard(name))
	best := -1
	for _, r := range routes {
		if !r.Enabled {
			continue
		}
		if len(r.Domains) == 0 && best < 0 {
			hook, timeout, best = r.Name, r.Timeout, 0
		}
		for _, s := range r.Domains {
			d, valid := NormDomain(withoutWildcard(s))
			if valid && len(d) > best && under(n, d) {
				hook, timeout, best = r.Name, r.Timeout, len(d)
			}
		}
	}
	return hook, timeout, best >= 0
}
