package dnshook

import (
	"fmt"
	"strings"
	"testing"
)

func TestTailRedactsAcrossBoundaries(t *testing.T) {
	t.Parallel()
	const secret = "s3cr3t-token-value"
	for i := 1; i < len(secret); i++ {
		out := newTail(MaxOutput, []string{secret})
		writeChunks(t, out, "before "+secret[:i], secret[i:]+" after")
		if got := out.String(); got != "before "+Redacted+" after" {
			t.Fatalf("write split at %d: %q", i, got)
		}

		// Place the start of the final byte window inside the secret.
		out = newTail(MaxOutput, []string{secret})
		padding := strings.Repeat(".", MaxOutput-len(secret)+i)
		writeChunks(t, out, strings.Repeat("-", len(secret)), secret[:i], secret[i:], padding)
		want := strings.Repeat("-", len(secret)-i) + Redacted + padding
		want = "…" + want[max(0, len(want)-MaxOutput):]
		if got := out.String(); got != want {
			t.Fatalf("window split at %d: %.40q, want %.40q", i, got, want)
		}
	}
}

func TestTailRedactsAtRawBufferEdge(t *testing.T) {
	t.Parallel()
	// Redacting two long values shrinks the buffer enough to expose the
	// suffix of the first one, which began before the retained bytes.
	const secret = "0123456789abcdefghijklmnopqrstuv"
	out := newTail(len(secret)+4, []string{secret})
	writeChunks(t, out, secret, secret, secret)
	if got := out.String(); got != "…"+Redacted+Redacted {
		t.Fatalf("raw buffer edge: %q", got)
	}
}

func TestTailOverlappingValues(t *testing.T) {
	t.Parallel()
	out := newTail(MaxOutput, envValues([]string{"A=abcd", "B=cdefg"}))
	writeChunks(t, out, "abc", "defg")
	if got := out.String(); got != Redacted {
		t.Fatalf("overlap: %q", got)
	}
}

func writeChunks(t *testing.T, out *tail, chunks ...string) {
	t.Helper()
	for _, chunk := range chunks {
		if _, err := out.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEscapeControls(t *testing.T) {
	t.Parallel()
	for _, bounds := range [][2]rune{{0x80, 0x9f}, {0x200e, 0x200f}, {0x202a, 0x202e}, {0x2066, 0x2069}} {
		for r := bounds[0]; r <= bounds[1]; r++ {
			out := newTail(MaxOutput, nil)
			writeChunks(t, out, "before", string(r), "after")
			if got, want := out.String(), fmt.Sprintf("before\\u{%04X}after", r); got != want {
				t.Errorf("%U: got %q, want %q", r, got, want)
			}
		}
	}
	const ordinary = "a\t\n\u00a0\u200d\u2010\u2029\u202f\u2065\u206aé"
	if got := escapeUntrusted(ordinary); got != ordinary {
		t.Errorf("changed ordinary text: %q", got)
	}
}

func TestShortValue(t *testing.T) {
	t.Parallel()
	out := newTail(MaxOutput, envValues([]string{"FLAG=1"}))
	writeChunks(t, out, "11: code=301")
	if got := out.String(); got != "[redacted][redacted]: code=30[redacted]" {
		t.Fatalf("short value: %q", got)
	}
}
