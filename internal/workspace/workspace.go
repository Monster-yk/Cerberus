// Package workspace gives each scan job a private temporary directory that
// is always removed afterwards.
package workspace

import (
	"os"
	"path/filepath"
)

// Workspace is one job's scratch area: Src holds the checkout, and other
// files (the downloaded archive) live beside it, outside what scanners read.
type Workspace struct {
	Root string
	Src  string
}

// New creates a workspace under base ("" means the OS temp dir). Directories
// are mode 0700 so other local users can't read customer code.
func New(base, prefix string) (*Workspace, error) {
	root, err := os.MkdirTemp(base, prefix)
	if err != nil {
		return nil, err
	}
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0o700); err != nil {
		_ = os.RemoveAll(root)
		return nil, err
	}
	return &Workspace{Root: root, Src: src}, nil
}

// Path returns a file path inside the workspace but outside Src.
func (w *Workspace) Path(name string) string {
	return filepath.Join(w.Root, name)
}

// Remove deletes everything. Call it with defer right after New.
func (w *Workspace) Remove() error {
	return os.RemoveAll(w.Root)
}
