// Package scanner defines the interface every Cerberus scanner implements
// and a registry that maps scanner names to implementations.
package scanner

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/finding"
)

// Input is what a scanner gets: a read-only checkout of one commit.
type Input struct {
	Dir    string // extracted repository root; treat its contents as hostile
	Repo   string // owner/name
	Commit string
	// Set by the worker; zero in the CLI. Scanners that persist side data
	// (dependency snapshots, SBOMs) key it by ScanID.
	ScanID       uuid.UUID
	OrgID        uuid.UUID
	RepositoryID uuid.UUID
}

// Scanner finds issues in a checkout. Implementations must respect ctx
// cancellation and must never execute code from the repository.
type Scanner interface {
	Name() string
	Scan(ctx context.Context, in Input) ([]finding.Finding, error)
}

// Registry holds the available scanners by name.
type Registry struct {
	mu       sync.RWMutex
	scanners map[string]Scanner
}

// NewRegistry builds a registry from scanners.
func NewRegistry(ss ...Scanner) *Registry {
	r := &Registry{scanners: map[string]Scanner{}}
	for _, s := range ss {
		r.Register(s)
	}
	return r
}

// Register adds or replaces a scanner.
func (r *Registry) Register(s Scanner) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scanners[s.Name()] = s
}

// Get returns the named scanner.
func (r *Registry) Get(name string) (Scanner, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.scanners[name]
	if !ok {
		return nil, fmt.Errorf("unknown scanner %q", name)
	}
	return s, nil
}

// Names lists registered scanners alphabetically.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.scanners))
	for n := range r.scanners {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
