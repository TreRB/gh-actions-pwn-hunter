// Package checks defines the check interface implemented by every PWn check
// and exposes a registry of all built-in checks.
package checks

import (
	"github.com/TreRB/gh-actions-pwn-hunter/internal/parse"
)

// Severity is a bug-bounty-style severity tier.
type Severity int

// Severity levels, ascending.
const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

// String renders a severity as an uppercase label.
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "INFO"
	case SeverityLow:
		return "LOW"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityHigh:
		return "HIGH"
	case SeverityCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

// Finding is one issue reported by one check against one workflow file.
type Finding struct {
	CheckID     string   `json:"check_id"`
	Severity    Severity `json:"-"`
	SeverityStr string   `json:"severity"`
	Title       string   `json:"title"`
	File        string   `json:"file"`
	Line        int      `json:"line,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Impact      string   `json:"impact,omitempty"`
	Fix         string   `json:"fix,omitempty"`
	// Repo is only set when scanning remote repos; empty for local scans.
	Repo string `json:"repo,omitempty"`
}

// NewFinding builds a Finding and auto-populates SeverityStr.
func NewFinding(id string, sev Severity, title, file string, line int, evidence, impact, fix string) Finding {
	return Finding{
		CheckID:     id,
		Severity:    sev,
		SeverityStr: sev.String(),
		Title:       title,
		File:        file,
		Line:        line,
		Evidence:    evidence,
		Impact:      impact,
		Fix:         fix,
	}
}

// Context carries data a check may need beyond the parsed workflow itself.
type Context struct {
	// CompromisedSHAs maps lowercased sha -> human description (incident).
	CompromisedSHAs map[string]string
}

// Check is the interface every PWn probe implements.
type Check interface {
	ID() string
	Name() string
	// Inspect analyzes a single parsed workflow and returns zero or more
	// findings.
	Inspect(wf *parse.Workflow, ctx *Context) []Finding
}

// Registry returns every built-in check, in canonical PW1..PW8 order.
func Registry() []Check {
	return []Check{
		&PW1PRTarget{},
		&PW2UnpinnedAction{},
		&PW3CompromisedSHA{},
		&PW4BroadTokenPerms{},
		&PW5SecretInRun{},
		&PW6SecretInOutput{},
		&PW7CompositeInjection{},
		&PW8WorkflowRunAbuse{},
	}
}
