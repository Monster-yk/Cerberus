// Package lockfile turns ecosystem lockfiles and manifests into the common
// deps.Package model. Each format is a Parser in a registry, so adding an
// ecosystem means adding one file (see docs/lockfiles.md).
package lockfile

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Monster-yk/cerberus/internal/fswalk"
	"github.com/Monster-yk/cerberus/internal/sca/deps"
)

// MaxBytes caps a single lockfile (big monorepo lockfiles are ~50 MB).
const MaxBytes = 64 << 20

// Parser reads one lockfile format.
type Parser interface {
	// Name is a short identifier, e.g. "package-lock.json".
	Name() string
	// Match reports whether a file (base name) is this format.
	Match(base string) bool
	// Parse reads data; dir gives access to sibling files (package.json,
	// pyproject.toml) through ReadSibling.
	Parse(f File) ([]deps.Package, error)
}

// File is a lockfile being parsed.
type File struct {
	Path string // relative, slash-separated
	Data []byte
	Abs  string // absolute path on disk ("" in tests)
}

// ReadSibling reads another file in the same directory (nil if absent).
func (f File) ReadSibling(name string) []byte {
	if f.Abs == "" {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(f.Abs), name)) //nolint:gosec // sibling of a walked file
	if err != nil {
		return nil
	}
	return b
}

// Registry is the ordered set of parsers.
var Registry = []Parser{
	goMod{}, packageLock{}, pnpmLock{}, yarnLock{}, requirements{}, poetryLock{}, pom{}, cargoLock{},
}

// For returns the parser for a base name, or nil.
func For(base string) Parser {
	for _, p := range Registry {
		if p.Match(base) {
			return p
		}
	}
	return nil
}

// Found is the result of scanning a tree for lockfiles.
type Found struct {
	Packages []deps.Package
	Files    []string          // lockfiles parsed
	Errors   map[string]string // lockfile -> parse error
}

// FindAll walks root, parses every recognised lockfile and returns all
// packages. When a directory has both a manifest-derived and a lockfile-
// derived view (package-lock.json and yarn.lock), both are kept; the graph
// merges duplicates.
func FindAll(ctx context.Context, root string) (Found, error) {
	res := Found{Errors: map[string]string{}}
	err := fswalk.Walk(ctx, root, fswalk.Options{MaxFileBytes: MaxBytes, SkipFiles: []string{}}, func(fl fswalk.File) error {
		p := For(path.Base(fl.Rel))
		if p == nil {
			return nil
		}
		data, err := os.ReadFile(fl.Path)
		if err != nil {
			return nil
		}
		pkgs, err := p.Parse(File{Path: fl.Rel, Data: data, Abs: fl.Path})
		if err != nil {
			res.Errors[fl.Rel] = err.Error()
			return nil
		}
		for i := range pkgs {
			pkgs[i].Source = fl.Rel
			pkgs[i].Fill()
		}
		res.Files = append(res.Files, fl.Rel)
		res.Packages = append(res.Packages, pkgs...)
		return nil
	})
	sort.Strings(res.Files)
	return res, err
}

// markRoots sets Direct on packages nobody depends on, for formats that do
// not record direct dependencies themselves.
func markRoots(pkgs []deps.Package) {
	for i := range pkgs {
		if len(pkgs[i].Parents) == 0 {
			pkgs[i].Direct = true
		}
	}
}

// NormalizePyPI applies PEP 503 name normalisation (Foo_Bar.baz -> foo-bar-baz).
func NormalizePyPI(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	dash := false
	for _, c := range name {
		if c == '-' || c == '_' || c == '.' {
			if !dash {
				b.WriteByte('-')
			}
			dash = true
			continue
		}
		dash = false
		b.WriteRune(c)
	}
	return b.String()
}

func errf(format string, a ...any) error { return fmt.Errorf("lockfile: "+format, a...) }
