package scans

import "testing"

func TestTransitions(t *testing.T) {
	legal := [][2]string{
		{StatusQueued, StatusRunning}, {StatusQueued, StatusCancelled},
		{StatusRunning, StatusSucceeded}, {StatusRunning, StatusFailed},
		{StatusRunning, StatusCancelled}, {StatusRunning, StatusQueued},
	}
	for _, p := range legal {
		if err := CheckTransition(p[0], p[1]); err != nil {
			t.Errorf("%v should be legal: %v", p, err)
		}
	}
	all := []string{StatusQueued, StatusRunning, StatusSucceeded, StatusFailed, StatusCancelled}
	illegal := 0
	for _, from := range all {
		for _, to := range all {
			if !CanTransition(from, to) {
				illegal++
			}
		}
	}
	if illegal != len(all)*len(all)-len(legal) {
		t.Fatalf("unexpected extra legal transitions")
	}
	for _, s := range []string{StatusSucceeded, StatusFailed, StatusCancelled} {
		if !IsTerminal(s) || CanTransition(s, StatusRunning) {
			t.Errorf("%s must be terminal", s)
		}
	}
}
