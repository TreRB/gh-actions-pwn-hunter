package checks

import (
	"github.com/TreRB/gh-actions-pwn-hunter/internal/parse"
)

// PW8WorkflowRunAbuse flags workflows that use the `workflow_run` trigger.
// These fire with the base-repo's secrets context after an upstream workflow
// completes — including the fork-originated upstream. Untrusted artifacts or
// outputs downloaded from the triggering run can poison the privileged
// workflow. Covered in GitHub's own pwn-request advisory.
type PW8WorkflowRunAbuse struct{}

// ID returns the check identifier.
func (PW8WorkflowRunAbuse) ID() string { return "PW8" }

// Name returns the check display name.
func (PW8WorkflowRunAbuse) Name() string { return "workflow_run trigger with privileged context" }

// Inspect runs the PW8 check.
func (c PW8WorkflowRunAbuse) Inspect(wf *parse.Workflow, ctx *Context) []Finding {
	triggers := wf.Triggers()
	hasWR := false
	for _, t := range triggers {
		if t == "workflow_run" {
			hasWR = true
			break
		}
	}
	if !hasWR {
		return nil
	}

	top := wf.Top()
	if top == nil {
		return nil
	}
	on := parse.MapGet(top, "on")
	if on == nil {
		on = parse.MapGet(top, "true")
	}

	line := parse.Line(on)

	return []Finding{NewFinding(
		c.ID(),
		SeverityHigh,
		c.Name(),
		wf.Path,
		line,
		"on: workflow_run",
		"workflow_run fires in the base-repo context with full secrets after an upstream workflow (possibly triggered by a fork PR) completes. Downloading artifacts from github.event.workflow_run and executing them is pwn-request-by-proxy.",
		"Treat any data from github.event.workflow_run as untrusted. Never download-and-execute artifacts directly. If you need the PR number/metadata, parse and validate before use.",
	)}
}
