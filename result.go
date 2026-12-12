package dnshook

import "time"

// Result is the outcome of one run. The host chooses its wire format.
type Result struct {
	Hook     string
	Output   string // redacted, escaped tail of combined stdout and stderr
	Exit     int    // -1 if the command did not start or returned no exit code
	Took     time.Duration
	TimedOut bool
}

// OK reports success.
func (r Result) OK() bool { return r.Exit == 0 && !r.TimedOut }
