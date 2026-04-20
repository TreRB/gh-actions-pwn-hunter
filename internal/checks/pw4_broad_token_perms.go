package checks

import (
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/parse"
)

// PW4BroadTokenPerms flags workflows where GITHUB_TOKEN defaults to full
// read/write (classic behavior when no permissions: block is set) or is
// explicitly set to write-all.
type PW4BroadTokenPerms struct{}

// ID returns the check identifier.
func (PW4BroadTokenPerms) ID() string { return "PW4" }

// Name returns the check display name.
func (PW4BroadTokenPerms) Name() string { return "GITHUB_TOKEN defaults to read/write" }

// Inspect runs the PW4 check.
func (c PW4BroadTokenPerms) Inspect(wf *parse.Workflow, ctx *Context) []Finding {
	top := wf.Top()
	if top == nil {
		return nil
	}
	topPerms := parse.MapGet(top, "permissions")

	// If top-level is explicitly write-all, report once.
	if topPerms != nil && isWriteAll(topPerms) {
		return []Finding{NewFinding(
			c.ID(),
			SeverityHigh,
			c.Name(),
			wf.Path,
			parse.Line(topPerms),
			"permissions: write-all",
			"Every job inherits full read/write on contents, issues, pull-requests, packages, etc. A single compromised step can push to main, publish packages, or approve PRs.",
			"Replace with a least-privilege block, e.g. `permissions: { contents: read }`, then grant per-job overrides where needed.",
		)}
	}

	// If top-level is present and not write-all, trust it (finer-grained).
	if topPerms != nil {
		return nil
	}

	// Top-level permissions missing. Now check jobs — if EVERY job has its
	// own permissions: block, we consider it covered. Otherwise report.
	jobs := wf.Jobs()
	if len(jobs) == 0 {
		return nil
	}
	uncovered := 0
	var worstLine int
	for _, job := range jobs {
		p := parse.MapGet(job.Node, "permissions")
		if p == nil || isWriteAll(p) {
			uncovered++
			if worstLine == 0 {
				worstLine = parse.Line(job.Node)
			}
		}
	}
	if uncovered == 0 {
		return nil
	}
	return []Finding{NewFinding(
		c.ID(),
		SeverityHigh,
		c.Name(),
		wf.Path,
		worstLine,
		"No top-level `permissions:` block; no job-level override for all jobs.",
		"Classic repos default GITHUB_TOKEN to read/write on nearly every scope. A compromised step can push to main, publish packages, approve PRs, etc.",
		"Add `permissions: { contents: read }` at the top level and override per-job (contents: write, packages: write, etc.) only where needed.",
	)}
}

// isWriteAll returns true if a permissions: node is explicitly the dangerous
// "write-all" shortcut.
func isWriteAll(n *yaml.Node) bool {
	if n == nil {
		return false
	}
	if n.Kind == yaml.ScalarNode && strings.EqualFold(n.Value, "write-all") {
		return true
	}
	return false
}
