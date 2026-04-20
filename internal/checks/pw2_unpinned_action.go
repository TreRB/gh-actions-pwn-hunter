package checks

import (
	"fmt"
	"strings"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/parse"
)

// PW2UnpinnedAction flags third-party actions referenced by tag/branch
// instead of a full 40-char commit SHA. Tags are mutable; a maintainer (or
// attacker with maintainer creds) can repoint a tag to malicious code.
type PW2UnpinnedAction struct{}

// ID returns the check identifier.
func (PW2UnpinnedAction) ID() string { return "PW2" }

// Name returns the check display name.
func (PW2UnpinnedAction) Name() string { return "Unpinned third-party action" }

// trustedOwners is a small allowlist of GitHub-official owners. Tag-level
// pinning for these is downgraded to MEDIUM rather than HIGH: still a risk
// (account takeover) but materially lower than a random user account.
var trustedOwners = map[string]struct{}{
	"actions": {},
	"github":  {},
	"docker":  {},
}

// Inspect runs the PW2 check.
func (c PW2UnpinnedAction) Inspect(wf *parse.Workflow, ctx *Context) []Finding {
	var findings []Finding
	for _, job := range wf.Jobs() {
		for _, step := range job.Steps() {
			uses := parse.StepUses(step)
			if uses == "" || parse.IsLocalUses(uses) {
				continue
			}
			owner, _, ref := parse.SplitUses(uses)
			if owner == "" || ref == "" {
				continue
			}
			if parse.IsFullSHA(ref) {
				continue
			}
			sev := SeverityHigh
			impact := "Maintainer (or attacker with maintainer creds) can push malicious code behind the tag at any time. See tj-actions/changed-files 2025 incident."
			owner = strings.ToLower(owner)
			if _, ok := trustedOwners[owner]; ok {
				sev = SeverityMedium
				impact = "GitHub-official owner. Still susceptible to account compromise; SHA-pin for defense-in-depth."
			}
			u := parse.MapGet(step, "uses")
			findings = append(findings, NewFinding(
				c.ID(),
				sev,
				c.Name(),
				wf.Path,
				parse.Line(u),
				fmt.Sprintf("uses: %s", uses),
				impact,
				"Replace @"+ref+" with a full 40-character commit SHA. Verify the SHA matches a known-good commit before pinning.",
			))
		}
	}
	return findings
}
