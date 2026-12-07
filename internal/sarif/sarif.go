// Package sarif renders findings as SARIF 2.1.0, the format GitHub code
// scanning and most IDEs read.
package sarif

import (
	"encoding/json"
	"io"
	"sort"

	"github.com/Monster-yk/cerberus/internal/finding"
)

// Schema is the SARIF 2.1.0 JSON schema URL.
const Schema = "https://json.schemastore.org/sarif-2.1.0.json"

// Log is a SARIF document.
type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run is one tool invocation.
type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

// Tool describes the analyser.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver is the tool component and its rules.
type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version,omitempty"`
	InformationURI string `json:"informationUri,omitempty"`
	Rules          []Rule `json:"rules"`
}

// Rule is a reportingDescriptor.
type Rule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name,omitempty"`
	ShortDescription     Message        `json:"shortDescription"`
	Help                 *Message       `json:"help,omitempty"`
	DefaultConfiguration Config         `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties,omitempty"`
}

// Config is a reportingConfiguration.
type Config struct {
	Level string `json:"level"`
}

// Message is a SARIF message.
type Message struct {
	Text string `json:"text"`
}

// Result is one finding.
type Result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             Message           `json:"message"`
	Locations           []Location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	CodeFlows           []CodeFlow        `json:"codeFlows,omitempty"`
}

// CodeFlow is a data-flow path (SAST taint findings).
type CodeFlow struct {
	ThreadFlows []ThreadFlow `json:"threadFlows"`
}

// ThreadFlow is an ordered list of locations.
type ThreadFlow struct {
	Locations []ThreadFlowLocation `json:"locations"`
}

// ThreadFlowLocation is one step of a flow.
type ThreadFlowLocation struct {
	Location FlowLocation `json:"location"`
	Kinds    []string     `json:"kinds,omitempty"`
}

// FlowLocation is a Location with a message describing the step.
type FlowLocation struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
	Message          *Message         `json:"message,omitempty"`
}

// Location points at a region of a file.
type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation is a file and region.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// ArtifactLocation is a relative URI.
type ArtifactLocation struct {
	URI string `json:"uri"`
}

// Region is a 1-based line range.
type Region struct {
	StartLine   int `json:"startLine"`
	EndLine     int `json:"endLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

// Level maps a Cerberus severity to a SARIF level.
func Level(sev string) string {
	switch sev {
	case finding.Critical, finding.High:
		return "error"
	case finding.Medium:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity is the CVSS-like score GitHub uses to rank alerts.
var securitySeverity = map[string]string{
	finding.Critical: "9.5", finding.High: "8.0", finding.Medium: "5.5", finding.Low: "3.0", finding.Info: "0.0",
}

// Build converts findings into a single-run SARIF log. Rules are derived
// from the findings (one per rule ID, with the highest severity seen).
func Build(toolName, version string, fs []finding.Finding) Log {
	type ruleInfo struct {
		f   finding.Finding
		sev string
	}
	byID := map[string]*ruleInfo{}
	for _, f := range fs {
		ri, ok := byID[f.RuleID]
		if !ok {
			byID[f.RuleID] = &ruleInfo{f: f, sev: f.Severity}
		} else if finding.Rank(f.Severity) > finding.Rank(ri.sev) {
			ri.sev = f.Severity
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	index := map[string]int{}
	rules := make([]Rule, 0, len(ids))
	for i, id := range ids {
		ri := byID[id]
		index[id] = i
		r := Rule{
			ID:                   id,
			Name:                 id,
			ShortDescription:     Message{Text: nonEmpty(ri.f.Title, id)},
			DefaultConfiguration: Config{Level: Level(ri.sev)},
			Properties: map[string]any{
				"security-severity": securitySeverity[ri.sev],
				"tags":              tags(ri.f),
			},
		}
		if ri.f.Remediation != "" {
			r.Help = &Message{Text: ri.f.Remediation}
		}
		rules = append(rules, r)
	}
	results := make([]Result, 0, len(fs))
	for _, f := range fs {
		res := Result{
			RuleID:    f.RuleID,
			RuleIndex: index[f.RuleID],
			Level:     Level(f.Severity),
			Message:   Message{Text: nonEmpty(f.Message, f.Title, f.RuleID)},
			Locations: []Location{{PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: nonEmpty(f.File, ".")},
			}}},
		}
		if f.StartLine > 0 {
			res.Locations[0].PhysicalLocation.Region = &Region{StartLine: f.StartLine, EndLine: max(f.EndLine, f.StartLine)}
		}
		if f.Fingerprint != "" {
			res.PartialFingerprints = map[string]string{"cerberus/v1": f.Fingerprint}
		}
		if len(f.Trace) > 0 {
			tf := ThreadFlow{}
			for _, st := range f.Trace {
				tf.Locations = append(tf.Locations, ThreadFlowLocation{
					Location: FlowLocation{
						PhysicalLocation: PhysicalLocation{
							ArtifactLocation: ArtifactLocation{URI: st.File},
							Region:           &Region{StartLine: max(st.Line, 1), StartColumn: st.Col},
						},
						Message: &Message{Text: st.Kind + ": " + st.Snippet},
					},
					Kinds: flowKinds(st.Kind),
				})
			}
			res.CodeFlows = []CodeFlow{{ThreadFlows: []ThreadFlow{tf}}}
		}
		results = append(results, res)
	}
	return Log{Schema: Schema, Version: "2.1.0", Runs: []Run{{
		Tool:    Tool{Driver: Driver{Name: toolName, Version: version, InformationURI: "https://github.com/Monster-yk/cerberus", Rules: rules}},
		Results: results,
	}}}
}

// flowKinds maps trace step kinds to SARIF threadFlowLocation kinds.
func flowKinds(k string) []string {
	switch k {
	case "source":
		return []string{"taint", "source"}
	case "sink":
		return []string{"taint", "sink"}
	case "call":
		return []string{"call"}
	case "return":
		return []string{"return"}
	}
	return []string{"acquire"}
}

func tags(f finding.Finding) []string {
	t := []string{"security", f.Scanner}
	if f.CWE != "" {
		t = append(t, "external/cwe/"+lower(f.CWE))
	}
	return t
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func nonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// Write encodes the log as indented JSON.
func Write(w io.Writer, l Log) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(l)
}
