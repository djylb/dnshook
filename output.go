package dnshook

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// envValues are the non-empty env_file values of a run, longest first:
// the secrets its output is redacted of.
func envValues(lines []string) []string {
	var out []string
	for _, l := range lines {
		if _, v, _ := strings.Cut(l, "="); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	slices.SortStableFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out
}

// Redacted replaces a secret in hook output.
const Redacted = "[redacted]"

// redact finds matches on the original bytes. Replacing one value in
// place could otherwise hide a match that overlaps it.
func redact(s string, secrets []string, cut bool) string {
	var ends []int
	for _, secret := range secrets {
		for start := 0; start < len(s); {
			offset := strings.Index(s[start:], secret)
			if offset < 0 {
				break
			}
			start += offset
			if ends == nil {
				ends = make([]int, len(s))
			}
			ends[start] = max(ends[start], start+len(secret))
			start++ // include overlapping occurrences
		}
	}

	var b strings.Builder
	end := 0
	if cut {
		end = partialPrefix(s, secrets)
	}
	for start, next := range ends {
		if next <= end {
			continue
		}
		if start >= end {
			b.WriteString(s[end:start])
			b.WriteString(Redacted)
		}
		end = next
	}
	if b.Len() == 0 {
		return s[end:]
	}
	b.WriteString(s[end:])
	return b.String()
}

// A secret may have started before the retained raw bytes. Redaction
// can shrink the output enough for its suffix to reach the final window.
func partialPrefix(s string, secrets []string) int {
	skip := 0
	for _, secret := range secrets {
		for n := min(len(secret)-1, len(s)); n > skip; n-- {
			if strings.HasSuffix(secret, s[:n]) {
				skip = n
				break
			}
		}
	}
	return skip
}

// tail keeps the output window plus enough raw bytes to recognize
// secrets spanning the window boundary, independent of write sizes.
type tail struct {
	secrets []string
	b       []byte
	mu      sync.Mutex
	max     int
	margin  int
	cut     bool
}

func newTail(maxN int, secrets []string) *tail {
	t := &tail{max: maxN, secrets: secrets}
	if len(secrets) > 0 {
		t.margin = len(secrets[0])
	}
	return t
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if over := len(t.b) - t.max - t.margin; over > 0 {
		t.b = append(t.b[:0], t.b[over:]...)
		t.cut = true
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	cut := t.cut
	s := redact(string(t.b), t.secrets, cut)
	if over := len(s) - t.max; over > 0 {
		s, cut = s[over:], true
	}
	s = escapeUntrusted(s)
	if cut {
		return "…" + s
	}
	return s
}

// escapeUntrusted preserves tabs and newlines. It uses \xNN for ASCII
// controls and \u{XXXX} for C1 and bidirectional formatting controls.
func escapeUntrusted(s string) string {
	s = strings.ToValidUTF8(s, "�")
	if !strings.ContainsFunc(s, untrustedControl) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case !untrustedControl(r):
			b.WriteRune(r)
		case r < utf8.RuneSelf:
			_, _ = fmt.Fprintf(&b, "\\x%02x", r)
		default:
			_, _ = fmt.Fprintf(&b, "\\u{%04X}", r)
		}
	}
	return b.String()
}

func untrustedControl(r rune) bool {
	if r < utf8.RuneSelf {
		return r < 0x20 && r != '\n' && r != '\t' || r == 0x7f
	}
	return r <= 0x9f || bidiControl(r)
}

func bidiControl(r rune) bool {
	return r == '\u200e' || r == '\u200f' ||
		r >= '\u202a' && r <= '\u202e' ||
		r >= '\u2066' && r <= '\u2069'
}
