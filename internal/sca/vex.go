package sca

import (
	"strings"
	"time"

	"github.com/Monster-yk/cerberus/internal/sca/osv"
)

// Statement is a VEX-style decision about one vulnerability: "not_affected
// because vulnerable_code_not_in_execute_path". Statements with status
// not_affected or fixed suppress matching findings (they are still listed,
// but never fail a check).
type Statement struct {
	VulnID        string     `yaml:"id"`      // advisory ID or alias (CVE-...)
	Package       string     `yaml:"package"` // optional: limit to one package name
	Status        string     `yaml:"status"`
	Justification string     `yaml:"justification"`
	Note          string     `yaml:"note"`
	Expires       *time.Time `yaml:"expires"`
}

// Suppresses reports whether the statement silences findings.
func (s Statement) Suppresses() bool { return s.Status == "not_affected" || s.Status == "fixed" }

// ValidJustifications are the CISA VEX "not_affected" justifications.
var ValidJustifications = map[string]bool{
	"component_not_present": true, "vulnerable_code_not_present": true, "vulnerable_code_not_in_execute_path": true,
	"vulnerable_code_cannot_be_controlled_by_adversary": true, "inline_mitigations_already_exist": true,
}

func matchVEX(sts []Statement, v osv.Vuln, pkg string) *Statement {
	ids := append([]string{v.ID}, v.Aliases...)
	for i := range sts {
		s := sts[i]
		if !s.Suppresses() || (s.Expires != nil && time.Now().After(*s.Expires)) {
			continue
		}
		if s.Package != "" && !strings.EqualFold(s.Package, pkg) {
			continue
		}
		for _, id := range ids {
			if strings.EqualFold(id, s.VulnID) {
				return &sts[i]
			}
		}
	}
	return nil
}
