package dnshook

import "time"

// Result is the outcome of one run. The host chooses its wire format.
type Result struct {
	Hook string
	// Output is the end of the combined stdout and stderr, at most MaxOutput
	// bytes before escaping. Every non-empty value of the env file is redacted
	// wherever it occurs, even a single digit. Control characters other than
	// tab and newline appear as \xNN or \u{XXXX}.
	Output   string
	Exit     int // -1 if the command did not start or returned no exit code
	Took     time.Duration
	TimedOut bool
}

// OK reports success.
func (r Result) OK() bool { return r.Exit == 0 && !r.TimedOut }
