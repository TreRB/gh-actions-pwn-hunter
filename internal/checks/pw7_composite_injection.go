package checks

import (
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/parse"
)

// PW7CompositeInjection flags composite action files (action.yml) that
// interpolate ${{ inputs.X }} directly into a shell `run:` block without
// validation. The attack: a caller workflow feeds a hostile input (e.g.
// from a PR body) through into this composite, achieving RCE in the caller.
type PW7CompositeInjection struct{}

// ID returns the check identifier.
func (PW7CompositeInjection) ID() string { return "PW7" }

// Name returns the check display name.
func (PW7CompositeInjection) Name() string { return "Composite action input flows into shell" }

var inputExpr = regexp.MustCompile(`\$\{\{\s*inputs\.([A-Za-z0-9_\-]+)\s*\}\}`)

// Inspect runs the PW7 check. Only fires when the workflow file "looks like"
// a composite action — i.e. path basename is action.yml / action.yaml AND
// top-level has `runs.using: composite`.
func (c PW7CompositeInjection) Inspect(wf *parse.Workflow, ctx *Context) []Finding {
	if !isCompositeActionPath(wf.Path) {
		return nil
	}
	top := wf.Top()
	if top == nil {
		return nil
	}
	runs := parse.MapGet(top, "runs")
	if runs == nil {
		return nil
	}
	using := parse.MapGet(runs, "using")
	if using == nil || using.Value != "composite" {
		return nil
	}
	steps := parse.MapGet(runs, "steps")
	if steps == nil || steps.Kind != yaml.SequenceNode {
		return nil
	}

	var findings []Finding
	for _, step := range steps.Content {
		runNode := parse.MapGet(step, "run")
		if runNode == nil {
			continue
		}
		run := runNode.Value
		matches := inputExpr.FindAllStringSubmatchIndex(run, -1)
		if len(matches) == 0 {
			continue
		}
		for _, m := range matches {
			inputName := run[m[2]:m[3]]
			line := parse.Line(runNode) + lineOffset(run, m[0])
			// Downgrade if the expression is flanked by a validating
			// expression earlier in the script (very rough heuristic).
			if looksValidated(run, inputName, m[0]) {
				continue
			}
			findings = append(findings, NewFinding(
				c.ID(),
				SeverityHigh,
				c.Name(),
				wf.Path,
				line,
				"run: ...${{ inputs."+inputName+" }}...",
				"Composite actions run with the calling workflow's context. Unvalidated input is a command-injection sink for every repo that calls this action.",
				"Pipe inputs via env: and validate inside the script (e.g. `case \"$X\" in ...`). Never inline ${{ inputs.* }} in shell bodies.",
			))
		}
	}
	return findings
}

// isCompositeActionPath returns true for action.yml / action.yaml (any case).
func isCompositeActionPath(path string) bool {
	base := path
	if i := strings.LastIndexAny(path, "/\\"); i >= 0 {
		base = path[i+1:]
	}
	base = strings.ToLower(base)
	return base == "action.yml" || base == "action.yaml"
}

// looksValidated is a tiny heuristic: if an earlier line references the same
// input name inside a case/if/test/regex block, we assume validation.
func looksValidated(run, name string, pos int) bool {
	before := run[:pos]
	// Any of these substrings before the sink count as "at least tried".
	for _, marker := range []string{"case ${{ inputs." + name, "if [[ \"${{ inputs." + name, "[[ \"${{ inputs." + name} {
		if strings.Contains(before, marker) {
			return true
		}
	}
	return false
}
