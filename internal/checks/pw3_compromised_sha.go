package checks

import (
	"fmt"
	"strings"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/parse"
)

// PW3CompromisedSHA flags `uses:` pins to SHAs on the known-compromised
// list (tj-actions/changed-files 2025, Ultralytics Dec 2024, etc.).
type PW3CompromisedSHA struct{}

// ID returns the check identifier.
func (PW3CompromisedSHA) ID() string { return "PW3" }

// Name returns the check display name.
func (PW3CompromisedSHA) Name() string { return "Known-compromised action SHA" }

// Inspect runs the PW3 check.
func (c PW3CompromisedSHA) Inspect(wf *parse.Workflow, ctx *Context) []Finding {
	if ctx == nil || len(ctx.CompromisedSHAs) == 0 {
		return nil
	}
	var findings []Finding
	for _, job := range wf.Jobs() {
		for _, step := range job.Steps() {
			uses := parse.StepUses(step)
			if uses == "" || parse.IsLocalUses(uses) {
				continue
			}
			_, _, ref := parse.SplitUses(uses)
			if !parse.IsFullSHA(ref) {
				continue
			}
			desc, hit := ctx.CompromisedSHAs[strings.ToLower(ref)]
			if !hit {
				continue
			}
			u := parse.MapGet(step, "uses")
			findings = append(findings, NewFinding(
				c.ID(),
				SeverityCritical,
				c.Name(),
				wf.Path,
				parse.Line(u),
				fmt.Sprintf("uses: %s", uses),
				"This commit SHA was published during a supply-chain compromise. Running it exfiltrates repository secrets. Incident: "+desc,
				"Remove this step immediately. Rotate any secrets this workflow has access to (CI tokens, cloud creds, package registry tokens). Replace with a pre-incident SHA.",
			))
		}
	}
	return findings
}
