// Package fswalk walks a checkout for scanners: it skips vendored and
// generated directories, huge and binary files, and paths matched by
// .gitignore-style patterns, and never follows symlinks.
package fswalk

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// DefaultSkipDirs are directory names never scanned.
var DefaultSkipDirs = []string{".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", ".terraform", "bower_components"}

// DefaultSkipFiles are file globs never scanned (lockfiles and minified assets).
var DefaultSkipFiles = []string{
	"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "Cargo.lock", "poetry.lock", "composer.lock", "Gemfile.lock",
	"*.min.js", "*.min.css", "*.map",
}

// Options configure a walk.
type Options struct {
	MaxFileBytes int64    // files larger than this are skipped; default 2 MiB
	SkipDirs     []string // directory names; default DefaultSkipDirs
	SkipFiles    []string // base-name globs; default DefaultSkipFiles
	Ignore       *Matcher // extra path patterns (e.g. from .gitignore)
}

// File is one regular, text file to scan.
type File struct {
	Path string // absolute path on disk
	Rel  string // slash-separated path relative to the root
	Size int64
}

// Walk calls fn for every file worth scanning. Returning an error from fn
// stops the walk.
func Walk(ctx context.Context, root string, o Options, fn func(File) error) error {
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = 2 << 20
	}
	if o.SkipDirs == nil {
		o.SkipDirs = DefaultSkipDirs
	}
	if o.SkipFiles == nil {
		o.SkipFiles = DefaultSkipFiles
	}
	if o.Ignore == nil {
		o.Ignore = LoadGitignore(root)
	}
	skipDir := map[string]bool{}
	for _, d := range o.SkipDirs {
		skipDir[d] = true
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (skipDir[d.Name()] || o.Ignore.Match(rel, true)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // symlinks, devices, sockets
		}
		for _, g := range o.SkipFiles {
			if ok, _ := path.Match(g, d.Name()); ok {
				return nil
			}
		}
		if o.Ignore.Match(rel, false) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > o.MaxFileBytes || info.Size() == 0 {
			return nil
		}
		if bin, err := IsBinaryFile(p); err != nil || bin {
			return nil
		}
		return fn(File{Path: p, Rel: rel, Size: info.Size()})
	})
}

// IsBinaryFile sniffs the first 8 KiB of a file.
func IsBinaryFile(p string) (bool, error) {
	f, err := os.Open(p) //nolint:gosec // path comes from our own walk
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 8<<10)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return false, err
	}
	return IsBinary(buf[:n]), nil
}

// IsBinary reports whether b looks like binary data: it has a NUL byte, or
// more than 30% of it is neither valid UTF-8 text nor common whitespace.
func IsBinary(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return true
	}
	bad := 0
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			// A rune cut off at the end of the sample is not evidence.
			if len(b)-i < utf8.UTFMax {
				break
			}
			bad++
		} else if r < 0x20 && r != '\n' && r != '\r' && r != '\t' && r != '\f' {
			bad++
		}
		i += size
	}
	return bad*10 > len(b)*3
}

// Matcher matches slash-separated relative paths against gitignore-style
// patterns: "*", "?", "**", leading "/" anchors, trailing "/" for
// directories and "!" negation. Later patterns win.
type Matcher struct {
	pats []pattern
	subs []*Matcher
}

type pattern struct {
	glob     string
	negate   bool
	dirOnly  bool
	anchored bool
}

// NewMatcher parses patterns (one per line, # comments allowed).
func NewMatcher(lines []string) *Matcher {
	m := &Matcher{}
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		p := pattern{}
		if strings.HasPrefix(l, "!") {
			p.negate, l = true, l[1:]
		}
		if strings.HasSuffix(l, "/") {
			p.dirOnly, l = true, strings.TrimSuffix(l, "/")
		}
		if strings.HasPrefix(l, "/") {
			p.anchored, l = true, l[1:]
		} else if strings.Contains(l, "/") {
			p.anchored = true
		}
		p.glob = l
		m.pats = append(m.pats, p)
	}
	return m
}

// LoadGitignore reads root/.gitignore; a missing file gives an empty matcher.
func LoadGitignore(root string) *Matcher {
	b, err := os.ReadFile(filepath.Join(root, ".gitignore")) //nolint:gosec // fixed name under root
	if err != nil {
		return &Matcher{}
	}
	return NewMatcher(strings.Split(string(b), "\n"))
}

// Match reports whether rel is ignored.
func (m *Matcher) Match(rel string, isDir bool) bool {
	if m == nil {
		return false
	}
	for _, sub := range m.subs {
		if sub.Match(rel, isDir) {
			return true
		}
	}
	ignored := false
	for _, p := range m.pats {
		if p.dirOnly && !isDir {
			continue
		}
		if p.matches(rel) {
			ignored = !p.negate
		}
	}
	return ignored
}

func (p pattern) matches(rel string) bool {
	if p.anchored {
		return globMatch(strings.Split(p.glob, "/"), strings.Split(rel, "/"))
	}
	// Unanchored patterns match any path component (the base name).
	ok, _ := path.Match(p.glob, path.Base(rel))
	return ok
}

// globMatch matches path segments, where a "**" segment spans zero or more segments.
func globMatch(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for i := 0; i <= len(segs); i++ {
				if globMatch(pat[1:], segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], segs[0]); !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

// Union returns a matcher that ignores a path when any of ms ignores it.
func Union(ms ...*Matcher) *Matcher {
	u := &Matcher{}
	for _, m := range ms {
		if m != nil {
			u.subs = append(u.subs, m)
		}
	}
	return u
}

// MatchPath reports whether a file is ignored either itself or through any
// parent directory, for callers that see paths without walking the tree
// (such as diffs).
func (m *Matcher) MatchPath(rel string) bool {
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		if m.Match(strings.Join(parts[:i], "/"), true) {
			return true
		}
	}
	return m.Match(rel, false)
}
