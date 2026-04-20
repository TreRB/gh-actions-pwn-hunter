package checks

import (
	"regexp"
	"strings"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/parse"
)

// PW1PRTarget flags workflows that run on pull_request_target AND check out
// the attacker-controlled PR ref. The classic pwn-request pattern.
type PW1PRTarget struct{}

// ID returns the check identifier.
func (PW1PRTarget) ID() string { return "PW1" }

// Name returns the check display name.
func (PW1PRTarget) Name() string { return "pull_request_target + untrusted checkout" }

// untrustedRefPatterns matches refs that resolve to the PR head (attacker).
var untrustedRefPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\$\{\{\s*github\.event\.pull_request\.head\.sha\s*\}\}`),
	regexp.MustCompile(`\$\{\{\s*github\.event\.pull_request\.head\.ref\s*\}\}`),
	regexp.MustCompile(`\$\{\{\s*github\.head_ref\s*\}\}`),
	regexp.MustCompile(`refs/pull/\$\{\{\s*github\.event\.pull_request\.number\s*\}\}/merge`),
	regexp.MustCompile(`refs/pull/\$\{\{\s*github\.event\.number\s*\}\}/merge`),
}

// Inspect runs the PW1 check.
func (c PW1PRTarget) Inspect(wf *parse.Workflow, ctx *Context) []Finding {
	triggers := wf.Triggers()
	hasPRT := false
	for _, t := range triggers {
		if t == "pull_request_target" {
			hasPRT = true
			break
		}
	}
	if !hasPRT {
		return nil
	}

	var findings []Finding
	for _, job := range wf.Jobs() {
		for _, step := range job.Steps() {
			uses := parse.StepUses(step)
			if !strings.HasPrefix(uses, "actions/checkout@") {
				continue
			}
			with := parse.StepWith(step)
			if with == nil {
				// No ref: defaults to base — which under pull_request_target is
				// the base branch (safe-ish). Not a finding.
				continue
			}
			ref := parse.MapGet(with, "ref")
			if ref == nil {
				continue
			}
			refVal := ref.Value
			var matched bool
			for _, re := range untrustedRefPatterns {
				if re.MatchString(refVal) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			findings = append(findings, NewFinding(
				c.ID(),
				SeverityCritical,
				c.Name(),
				wf.Path,
				parse.Line(ref),
				"ref: "+refVal,
				"pull_request_target runs in the base-repo context with full secrets. Checking out the PR head executes attacker code with those secrets.",
				"Use pull_request trigger instead, OR split into two workflows: one pull_request_target that labels/comments, another pull_request that runs untrusted code without secrets.",
			))
		}
	}
	return findings
}
