package scans

import "fmt"

// The scan (and scan job) state machine:
//
//	queued ──► running ──► succeeded
//	   │          ├──────► failed
//	   └──────────┴──────► cancelled
//
// running ──► queued is allowed for jobs only (a transient failure puts the
// job back so it is retried under the concurrency limit). Terminal states
// never change.
var transitions = map[string][]string{
	StatusQueued:  {StatusRunning, StatusCancelled},
	StatusRunning: {StatusSucceeded, StatusFailed, StatusCancelled, StatusQueued},
}

// IsTerminal reports whether a status can never change again.
func IsTerminal(status string) bool {
	switch status {
	case StatusSucceeded, StatusFailed, StatusCancelled:
		return true
	}
	return false
}

// CanTransition reports whether from -> to is a legal move.
func CanTransition(from, to string) bool {
	for _, t := range transitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// CheckTransition returns an error for an illegal move.
func CheckTransition(from, to string) error {
	if !CanTransition(from, to) {
		return fmt.Errorf("illegal scan transition %s -> %s", from, to)
	}
	return nil
}
