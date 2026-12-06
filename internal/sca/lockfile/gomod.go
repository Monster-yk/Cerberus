package lockfile

import (
	"golang.org/x/mod/modfile"

	"github.com/Monster-yk/cerberus/internal/sca/deps"
)

// goMod reads go.mod. Since Go 1.17 go.mod lists every module in the build
// list, with "// indirect" marking non-direct ones, so go.sum is not needed.
type goMod struct{}

func (goMod) Name() string           { return "go.mod" }
func (goMod) Match(base string) bool { return base == "go.mod" }

func (goMod) Parse(f File) ([]deps.Package, error) {
	mf, err := modfile.Parse(f.Path, f.Data, nil)
	if err != nil {
		return nil, errf("go.mod: %w", err)
	}
	replaced := map[string]modfile.Replace{}
	for _, r := range mf.Replace {
		replaced[r.Old.Path] = *r
	}
	var out []deps.Package
	if mf.Go != nil {
		// The toolchain itself is a dependency with advisories (stdlib).
		out = append(out, deps.Package{Ecosystem: deps.Go, Name: "stdlib", Version: "v" + mf.Go.Version, Direct: true})
	}
	for _, r := range mf.Require {
		name, ver := r.Mod.Path, r.Mod.Version
		if rep, ok := replaced[name]; ok {
			if rep.New.Version == "" {
				continue // replaced by a local directory: nothing to look up
			}
			name, ver = rep.New.Path, rep.New.Version
		}
		out = append(out, deps.Package{Ecosystem: deps.Go, Name: name, Version: ver, Direct: !r.Indirect})
	}
	return out, nil
}
