package dast

import (
	"context"
	"errors"
	"fmt"
	"net/url"
)

// Options configure a scan.
type Options struct {
	Target      string
	Scope       Scope // Hosts defaults to the target host
	Token       string
	RPS         float64 // default 5
	MaxRequests int64   // default 2000
	MaxPages    int     // default 200
	MaxDepth    int     // default 5
	Active      bool    // run the safe active probes
	KillFile    string
	Verifier    Verifier
}

// Report is a scan outcome.
type Report struct {
	Verified string // how ownership was proven
	Pages    int
	Requests int64
	Alerts   []Alert
	Stopped  error // ErrKilled / ErrBudget when the scan ended early
}

// Run verifies ownership, crawls, and runs the checks. The returned
// client can be killed from another goroutine via the kill callback.
func Run(ctx context.Context, o Options, onClient func(*Client)) (Report, error) {
	var rep Report
	target, err := url.Parse(o.Target)
	if err != nil || target.Host == "" {
		return rep, fmt.Errorf("dast: bad target %q", o.Target)
	}
	if len(o.Scope.Hosts) == 0 {
		o.Scope.Hosts = []string{target.Hostname()}
	}
	if !o.Scope.Allows(target) {
		return rep, errors.New("dast: the target itself is out of scope")
	}
	how, err := o.Verifier.Verify(ctx, target, o.Token)
	if err != nil {
		return rep, err
	}
	rep.Verified = how
	if o.RPS <= 0 {
		o.RPS = 5
	}
	if o.MaxRequests <= 0 {
		o.MaxRequests = 2000
	}
	if o.MaxPages <= 0 {
		o.MaxPages = 200
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = 5
	}
	c := NewClient(o.Scope, o.RPS, o.MaxRequests)
	c.KillFile = o.KillFile
	if onClient != nil {
		onClient(c)
	}
	pages, err := Crawl(ctx, c, target, o.MaxPages, o.MaxDepth)
	rep.Pages = len(pages)
	if err != nil {
		rep.Stopped = err
	}
	for _, p := range pages {
		rep.Alerts = append(rep.Alerts, Passive(p)...)
	}
	if o.Active && rep.Stopped == nil {
		for _, p := range pages {
			as, err := Active(ctx, c, p)
			rep.Alerts = append(rep.Alerts, as...)
			if err != nil {
				rep.Stopped = err
				break
			}
		}
	}
	rep.Requests = c.Sent()
	return rep, nil
}
